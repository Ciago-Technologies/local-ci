package serve

import (
	"context"
	"sync"
)

// JobKind distinguishes queued work.
type JobKind string

const (
	JobReview  JobKind = "review"
	JobCommand JobKind = "command"
)

// Job is one unit of queued work.
type Job struct {
	Kind        JobKind
	ProjectPath string
	ProjectID   int64
	MRIID       int
	// Note carries the triggering comment for command jobs.
	Note *NoteEvent
	// Reason is a short human label for logs ("mr opened", ...).
	Reason string
	// Run executes the job. Injected by the server so the queue
	// stays platform-agnostic and testable.
	Run func(ctx context.Context, job Job) error
}

// queueKey serialises work: one job at a time per PROJECT.
// Jobs for different MRs of one project share one working copy
// (mirror + checkout + warm index), so per-MR serialisation
// alone let two MRs race on the same checkout.
func (j Job) queueKey() string {
	return j.ProjectPath
}

// supersedeKey identifies the MR a queued review belongs to: a
// newer review for the same MR replaces the queued one, without
// dropping queued reviews for other MRs of the project.
func (j Job) supersedeKey() string {
	return j.ProjectPath + "!" + itoa(j.MRIID)
}

// maxPendingJobs caps queued work: webhook floods (or a stuck
// provider) must not grow memory without bound. Enqueue returns
// false at the cap and the webhook answers 503 so the platform
// retries later.
const maxPendingJobs = 256

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// Queue is an in-process job queue: per-project serialisation
// (one job per project at a time; MRs of a project share a
// working copy), a global concurrency cap, a pending cap, and
// superseding — a queued review job for an MR is replaced by a
// newer one (the newest head is what matters), while command
// jobs are never dropped.
type Queue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	pending  []Job
	running  map[string]bool // queueKey -> running
	inflight int
	cap      int
	closed   bool
	wg       sync.WaitGroup
	onError  func(job Job, err error)
}

// NewQueue builds a queue with the given global concurrency cap.
func NewQueue(capacity int, onError func(job Job, err error)) *Queue {
	if capacity < 1 {
		capacity = 1
	}
	q := &Queue{running: map[string]bool{}, cap: capacity, onError: onError}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Enqueue adds a job. A queued (not yet running) review job for
// the same MR is superseded by the new one. Returns false when
// the queue is closed.
func (q *Queue) Enqueue(job Job) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	if job.Kind == JobReview {
		key := job.supersedeKey()
		kept := q.pending[:0]
		for _, p := range q.pending {
			if p.Kind == JobReview && p.supersedeKey() == key {
				continue // superseded
			}
			kept = append(kept, p)
		}
		q.pending = kept
	}
	if len(q.pending) >= maxPendingJobs {
		return false
	}
	q.pending = append(q.pending, job)
	q.cond.Broadcast()
	return true
}

// Start launches the dispatcher goroutine.
func (q *Queue) Start(ctx context.Context) {
	go func() {
		<-ctx.Done()
		q.Close()
	}()
	go q.dispatch(ctx)
}

func (q *Queue) dispatch(ctx context.Context) {
	for {
		q.mu.Lock()
		for !q.closed && !q.runnableLocked() {
			q.cond.Wait()
		}
		if q.closed {
			q.mu.Unlock()
			return
		}
		idx := q.nextLocked()
		job := q.pending[idx]
		q.pending = append(q.pending[:idx], q.pending[idx+1:]...)
		q.running[job.queueKey()] = true
		q.inflight++
		q.wg.Add(1)
		q.mu.Unlock()

		go func(job Job) {
			defer q.wg.Done()
			err := job.Run(ctx, job)
			q.mu.Lock()
			delete(q.running, job.queueKey())
			q.inflight--
			q.cond.Broadcast()
			q.mu.Unlock()
			if err != nil && q.onError != nil {
				q.onError(job, err)
			}
		}(job)
	}
}

// runnableLocked reports whether any pending job can start now.
func (q *Queue) runnableLocked() bool {
	return q.nextLocked() >= 0
}

// nextLocked returns the index of the first pending job whose project
// is not already running and which fits the global cap.
func (q *Queue) nextLocked() int {
	if q.inflight >= q.cap {
		return -1
	}
	for i, p := range q.pending {
		if !q.running[p.queueKey()] {
			return i
		}
	}
	return -1
}

// Close stops accepting jobs and waits for running jobs to
// finish (queued jobs are dropped — webhooks will re-fire on
// the next MR update, and state is persisted per review).
func (q *Queue) Close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
	q.wg.Wait()
}

// Stats reports queue depth for /healthz and logs.
func (q *Queue) Stats() (pending, inflight int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending), q.inflight
}
