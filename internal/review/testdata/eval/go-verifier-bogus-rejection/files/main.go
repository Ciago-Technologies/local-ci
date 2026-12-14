package main

import "fmt"

type User struct{ Name string }

func firstName(users map[string]*User, id string) string {
	u := users[id]
	return u.Name
}

func main() {
	fmt.Println(firstName(nil, "u1"))
}
