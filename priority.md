| Issue | Backlog item | Key Focus & Trade-off |
| --- | --- | --- |
| [#18](https://github.com) | **Authentication Rate Limiting** | Blocks brute-force/exhaustion; risk of locking out shared IPs. |
| [#17](https://github.com) | **Connection Limits** | Caps memory/descriptor exhaustion; won't stop slow auth guessing. |
| [#20](https://github.com) | **Graceful Shutdown** | Prevents mid-flight corruption on restarts; low value if not deploying often. |
| [#3](https://github.com) | **Backup and Recovery Validation** | Proves restore processes work; saves you post-outage rather than preventing it. |
| [#13](https://github.com) | **Audit Authentication Events** | Provides signal to tune #18; visibility only without enforcement. |
| [#14](https://github.com) | **Audit Key Lifecycle Events** | Aids key accountability/debugging; pairs with #22 (`Key Rotation and Revocation`, `priority:medium`). |

