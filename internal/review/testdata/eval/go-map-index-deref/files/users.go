package users

type User struct{ Name string }

func FirstName(users map[string]*User, id string) string {
	u := users[id]
	return u.Name
}
