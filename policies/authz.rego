package http.authz

import rego.v1

default allow := false

allow if {
	input.method == "GET"
	input.path == "/resource"
	input.roles[_] == "reader"
}

allow if {
	input.roles[_] == "admin"
}
