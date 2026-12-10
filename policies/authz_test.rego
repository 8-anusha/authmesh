package authmesh.authz_test

import rego.v1

import data.authmesh.authz

dev_alice := {"active": true, "roles": ["developer"], "groups": ["engineering"]}
viewer_carol := {"active": true, "roles": ["viewer"], "groups": ["finance"]}
admin_bob := {"active": true, "roles": ["admin"], "groups": ["engineering"]}
manager_dave := {"active": true, "roles": ["manager"], "groups": ["finance"]}

test_developer_can_write_dev if {
	authz.allow with input as {"user": dev_alice, "action": "write", "resource": {"environment": "development"}}
}

test_developer_cannot_read_prod if {
	not authz.allow with input as {"user": dev_alice, "action": "read", "resource": {"environment": "production"}}
}

test_developer_outside_engineering_denied if {
	not authz.allow with input as {
		"user": {"active": true, "roles": ["developer"], "groups": ["finance"]},
		"action": "read",
		"resource": {"environment": "development"},
	}
}

test_viewer_read_only if {
	authz.allow with input as {"user": viewer_carol, "action": "read", "resource": {"environment": "development"}}
	not authz.allow with input as {"user": viewer_carol, "action": "write", "resource": {"environment": "development"}}
}

test_manager_reads_prod_but_cannot_write if {
	authz.allow with input as {"user": manager_dave, "action": "read", "resource": {"environment": "production"}}
	not authz.allow with input as {"user": manager_dave, "action": "write", "resource": {"environment": "production"}}
}

test_admin_can_do_anything if {
	authz.allow with input as {"user": admin_bob, "action": "write", "resource": {"environment": "production"}}
}

test_inactive_user_denied_even_as_admin if {
	not authz.allow with input as {
		"user": {"active": false, "roles": ["admin"], "groups": []},
		"action": "read",
		"resource": {"environment": "development"},
	}
}

test_empty_input_denied if {
	not authz.allow with input as {}
}

# --- Phase 3: user management ---------------------------------------

test_admin_can_manage_users if {
	every action in ["read", "create", "activate", "deactivate"] {
		authz.allow with input as {"user": admin_bob, "action": action, "resource": {"type": "users"}}
	}
}

test_admin_cannot_delete_users if {
	not authz.allow with input as {"user": admin_bob, "action": "delete", "resource": {"type": "users"}}
}

test_admin_unknown_resource_type_denied if {
	not authz.allow with input as {"user": admin_bob, "action": "read", "resource": {"type": "billing"}}
}

test_non_admins_cannot_manage_users if {
	not authz.allow with input as {"user": dev_alice, "action": "create", "resource": {"type": "users"}}
	not authz.allow with input as {"user": viewer_carol, "action": "read", "resource": {"type": "users"}}
	not authz.allow with input as {"user": manager_dave, "action": "deactivate", "resource": {"type": "users"}}
}

test_inactive_admin_cannot_manage_users if {
	not authz.allow with input as {
		"user": {"active": false, "roles": ["admin"], "groups": []},
		"action": "deactivate",
		"resource": {"type": "users"},
	}
}

# --- Phase 4: audit log ---------------------------------------------

test_admin_can_read_audit if {
	authz.allow with input as {"user": admin_bob, "action": "read", "resource": {"type": "audit"}}
}

test_admin_cannot_modify_audit if {
	not authz.allow with input as {"user": admin_bob, "action": "write", "resource": {"type": "audit"}}
	not authz.allow with input as {"user": admin_bob, "action": "delete", "resource": {"type": "audit"}}
}

test_non_admins_cannot_read_audit if {
	not authz.allow with input as {"user": dev_alice, "action": "read", "resource": {"type": "audit"}}
	not authz.allow with input as {"user": viewer_carol, "action": "read", "resource": {"type": "audit"}}
	not authz.allow with input as {"user": manager_dave, "action": "read", "resource": {"type": "audit"}}
}
