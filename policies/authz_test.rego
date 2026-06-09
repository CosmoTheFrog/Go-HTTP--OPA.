package http.authz

import rego.v1

test_reader_can_get_resource if {
	allow with input as {"method": "GET", "path": "/resource", "roles": ["reader"]}
}

test_admin_can_use_any_method if {
	allow with input as {"method": "DELETE", "path": "/resource", "roles": ["admin"]}
}

test_writer_cannot_get_resource if {
	not allow with input as {"method": "GET", "path": "/resource", "roles": ["writer"]}
}

test_reader_cannot_post_resource if {
	not allow with input as {"method": "POST", "path": "/resource", "roles": ["reader"]}
}
