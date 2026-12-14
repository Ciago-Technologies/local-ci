// LocalCI CI — Jenkins pipeline (5 Dec 2026).
//
// Primary CI for this repo: the Jenkins job `localci` on the OCI VM
// polls GitLab every ~5 minutes. GitLab CI is demoted (Free shared-
// runner minutes exhausted 4 Dec 2026); the GitHub Action remains
// @v0.7.4 until the next GitHub tag. Mirrors the Osier pipeline
// pattern (docker agent, docs-only skip, GitLab status reporting).
//
// Agent: localci-ci-agent:1 (~/jenkins/Dockerfile.agent-go on the VM:
// digest-pinned golang:1.26-bookworm, govulncheck preinstalled).
// Capped at 1 CPU / 2 GB: the VM also serves CampusMeet production.

pipeline {
  agent {
    docker {
      image 'localci-ci-agent:1'
      // docker-workflow runs the container as the node user (uid 1000),
      // not root, so the Go caches live under /cache (image dirs owned
      // 1000:1000; fresh volumes inherit that ownership).
      args '--cpus=1 --memory=2g -v localci-go-build:/cache/go-build -v localci-go-mod:/cache/go-mod'
    }
  }
  options {
    disableConcurrentBuilds(abortPrevious: true)
    timeout(time: 30, unit: 'MINUTES')
    timestamps()
    gitLabConnection('gitlab')
    skipDefaultCheckout(true)
  }
  environment {
    CGO_ENABLED = '0'
    // go.mod requires 1.23; the agent ships 1.26.11. 'local' prevents
    // any toolchain download attempt.
    GOTOOLCHAIN = 'local'
    // Agent runs as uid 1000 with HOME=/ (no passwd entry); point Go
    // at the cache volumes explicitly.
    GOCACHE = '/cache/go-build'
    GOMODCACHE = '/cache/go-mod'
    HOME = '/tmp'
  }
  stages {
    stage('checkout') {
      steps {
        checkout scm
        script {
          // Docs-only skip: if every file changed since the previous
          // (successful) build is Markdown or under docs/, the
          // vet/test/build stages are skipped. First build runs all.
          env.DOCS_ONLY = 'false'
          def prev = env.GIT_PREVIOUS_SUCCESSFUL_COMMIT ?: env.GIT_PREVIOUS_COMMIT
          if (prev) {
            def hasPrev = sh(script: "git cat-file -e ${prev}^{commit} 2>/dev/null && echo yes || echo no", returnStdout: true).trim()
            if (hasPrev == 'yes') {
              def files = sh(script: "git diff --name-only ${prev}..${env.GIT_COMMIT}", returnStdout: true).trim().readLines().findAll { it }
              if (files && files.every { it.endsWith('.md') || it.startsWith('docs/') }) {
                env.DOCS_ONLY = 'true'
                echo "Docs-only change (${files.size()} file(s)) — vet/test/build stages skipped."
              }
            }
          }
          try { updateGitlabCommitStatus name: 'jenkins', state: 'running' } catch (e) { echo "GitLab status update skipped (${e.message})" }
        }
      }
    }
    stage('vet+gofmt') {
      when { expression { env.DOCS_ONLY != 'true' } }
      steps {
        sh 'go vet ./...'
        sh '''
          unformatted=$(gofmt -l .)
          if [ -n "$unformatted" ]; then
            echo "FAIL: files not gofmt-clean:" >&2
            echo "$unformatted" >&2
            exit 1
          fi
          echo "gofmt: all files clean"
        '''
      }
    }
    stage('test') {
      when { expression { env.DOCS_ONLY != 'true' } }
      steps {
        sh 'go test -count=1 ./...'
      }
    }
    stage('govulncheck') {
      when { expression { env.DOCS_ONLY != 'true' } }
      steps {
        sh 'govulncheck ./...'
      }
    }
    stage('cross-build') {
      when { expression { env.DOCS_ONLY != 'true' } }
      steps {
        sh '''
          rm -rf dist && mkdir -p dist/stage
          for target in "linux amd64" "linux arm64" "darwin amd64" "darwin arm64" "windows amd64" "windows arm64"; do
            set -- $target
            os=$1; arch=$2
            bin=localci
            if [ "$os" = "windows" ]; then bin=localci.exe; fi
            echo "Building $os/$arch"
            GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "dist/stage/$bin" .
            if [ "$os" = "windows" ]; then
              (cd dist/stage && zip -q "../localci_${os}_${arch}.zip" "$bin")
            else
              tar -czf "dist/localci_${os}_${arch}.tar.gz" -C dist/stage "$bin"
            fi
            rm -f "dist/stage/$bin"
          done
          rmdir dist/stage
          (cd dist && sha256sum localci_* > checksums.txt && cat checksums.txt)
          ls -la dist/
        '''
        archiveArtifacts artifacts: 'dist/**', fingerprint: true
      }
    }
  }
  post {
    success { script { try { updateGitlabCommitStatus name: 'jenkins', state: 'success' } catch (e) { echo "GitLab status update skipped (${e.message})" } } }
    failure { script { try { updateGitlabCommitStatus name: 'jenkins', state: 'failed' } catch (e) { echo "GitLab status update skipped (${e.message})" } } }
    aborted { script { try { updateGitlabCommitStatus name: 'jenkins', state: 'canceled' } catch (e) { echo "GitLab status update skipped (${e.message})" } } }
    always {
      cleanWs()
    }
  }
}
