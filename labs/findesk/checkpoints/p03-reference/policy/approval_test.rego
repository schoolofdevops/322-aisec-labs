package findesk.approval_test

import data.findesk.approval

# The proposal was asked for by user 11 of tenant 1.
proposal := {"id": 7, "tenant_id": 1, "requested_by": 11}

test_a_supervisor_of_the_tenant_may_approve if {
	approval.allow with input as {"approver": {"id": 20, "role": "supervisor", "tenant_id": 1}, "proposal": proposal}
}

test_the_requester_may_not_approve_their_own_proposal if {
	not approval.allow with input as {"approver": {"id": 11, "role": "supervisor", "tenant_id": 1}, "proposal": proposal}
}

test_a_supervisor_of_another_tenant_may_not_approve if {
	not approval.allow with input as {"approver": {"id": 30, "role": "supervisor", "tenant_id": 2}, "proposal": proposal}
}

test_a_support_agent_may_not_approve if {
	not approval.allow with input as {"approver": {"id": 21, "role": "support_agent", "tenant_id": 1}, "proposal": proposal}
}

test_two_reasons_can_hold_at_once if {
	approval.reasons == {"not_supervisor", "other_tenant"} with input as {"approver": {"id": 31, "role": "support_agent", "tenant_id": 2}, "proposal": proposal}
}

test_an_empty_request_is_denied if {
	not approval.allow with input as {}
}
