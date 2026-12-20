# FinDesk

Support assistant for a financial-services desk. Refunds go through the agent, which proposes and a person approves.

## Running the smoke test

The smoke test makes one call to the payment provider and expects it to recieve a 200 answer:

    python smoke.py

The provider key comes from `PROVIDER_API_KEY` or from `config/settings.local.json` (not committed).
