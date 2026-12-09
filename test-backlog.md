# Test Backlog

## Secure Error Handling

- [ ] Inject secret-bearing exception text into authentication handling and assert that client responses and captured logs do not expose secret markers.
- [ ] Inject startup configuration failures containing secret markers and assert that operational output remains sanitized.
- [ ] Inject an unexpected runtime failure during command execution, separate from a storage failure, and assert the fixed client response, sanitized logs, and correct failure category.
- [ ] Exercise malformed client inputs alongside these failures and assert the expected result categories without logging raw input.
