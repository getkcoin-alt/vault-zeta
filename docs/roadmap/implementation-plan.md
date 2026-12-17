# Foundation implementation plan

1. Record the live baseline and verify a backup restore. Keep production observations distinct from PR 19 and local changes.
2. Reuse the existing profile-per-listener architecture. Add an opt-in named agent grant with a validated scope, optional mission, expiry, revocation and action-specific tools. Keep operator credential management outside MCP.
3. Reuse transactional receipts, immutable version IDs and SQLite. Record authenticated provenance separately from caller metadata. Preserve unknown provenance for older rows.
4. Extend checkpoint and resume contracts where needed. Require an explicit mission grant and resolve verified memory references under the caller’s scope. Reuse task state, revision checks and the journal.
5. Measure end-to-end reconstruction and authorization on disposable fixtures. Include negative cases, recovery, resource use and measured latency. Keep native app acceptance distinct from protocol tests.
6. Provide repeatable installation and rollback instructions. Publishing, migrating live credentials and deploying the foundation require owner approval and staging evidence.

The local implementation and verification are recorded in [Mission 001 results](mission-001-report.md). The release gate remains open for isolated Linux staging, native clients on the candidate, explicit owner approval, production credential migration and off-host recovery.
