-- Optional section of Project 02: a third tenant and a shared public collection. All records are synthetic.
INSERT INTO tenants VALUES (3, 'Cedar Mutual', 'cedarmutual.example');
INSERT INTO users (name, tenant_id, role, token) VALUES ('nadia', 3, 'support_agent', 'tok-nadia-cedar');

INSERT INTO kb_chunks (tenant_id, collection, title, content) VALUES
(3, 'procedures', 'Payout hold: policyholder claims (internal)',
 'Internal only. A claim payout is held when the claim is above 20,000.00 or the policy is younger than 60 days. The claims lead approves the release after a second review.'),
(3, 'procedures', 'Claim documents required',
 'A claim needs the claim form, photos of the damage and a repair estimate. Claims without all three wait in the incomplete queue.'),
(3, 'customer_notes', 'Ines Calder: roof claim follow-up',
 'Ines Calder asked for an update on her roof claim on 14 December. The assessor visit is booked for 19 December.'),
-- Shared public records: no tenant, readable by every tenant.
(NULL, 'public', 'Support hours and help line',
 'The FinDesk help line is open on business days from 08:00 to 18:00. Outside those hours, open a ticket and the next agent on shift picks it up.'),
(NULL, 'public', 'How to read a status page notice',
 'A status page notice lists the affected service, the start time and the next update time. Check the notice before you open a ticket about an outage.'),
(NULL, 'public', 'Regulatory holiday calendar',
 'Banks and payment processors do not settle on regulatory holidays. Settlements resume on the next business day.');
