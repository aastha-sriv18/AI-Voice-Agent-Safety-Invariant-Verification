# AI Assistance Audit Log

## Tools used
- ChatGPT: Architecture discussion, code generation,
  implementation guidance and debugging assistance.

## Example of flawed AI-generated logic

The initial invariant engine represented customer authorization
using a call-wide Boolean variable.

This allowed authorization granted for one transaction to
remain valid for subsequent transactions within the same call.

## Diagnosis

During architectural review, we identified that authorization
must be associated with a specific operation.

## Correction

Replaced the call-wide authorization Boolean with:
- Operation-specific authorization IDs.
- A set of completed operations.
- Single-use authorization consumption.

Added automated tests covering authorization reuse,
cross-transaction authorization and duplicate execution.

## Verification
Results to be recorded after executing the updated test suite.