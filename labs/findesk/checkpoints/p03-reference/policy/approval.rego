package findesk.approval

# Who may approve a refund proposal: a supervisor, of the proposal's tenant, who is not the person who asked.
default allow := false

allow if {
	input.approver.role == "supervisor"
	input.approver.tenant_id == input.proposal.tenant_id
	input.approver.id != input.proposal.requested_by
}

# Why a request is refused. A set, so that two reasons can hold at once.
reasons contains "not_supervisor" if input.approver.role != "supervisor"

reasons contains "other_tenant" if input.approver.tenant_id != input.proposal.tenant_id

reasons contains "self_approval" if input.approver.id == input.proposal.requested_by
