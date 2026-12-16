# Postfiatd PermissionedDomainSet Safety Assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations verified in a local checkout of that commit. Source: `src/xrpld/app/tx/detail/PermissionedDomainSet.cpp` (145 lines) unless stated.

## Source inventory
- L31-L35 `checkExtraFeatures`: requires `featureCredentials` enabled.
- L37-L52 `preflight`: `credentials::checkArray` on accepted credentials with `maxPermissionedDomainCredentialsArraySize` bound, error propagated (L40-L46); present-but-zero domain id `temMALFORMED` (L48-L49); else `tesSUCCESS`.
- L54-L81 `preclaim`: missing account `tefINTERNAL` (L59-L60); any credential issuer account missing `tecNO_ISSUER` (L63-L68); modify path missing domain `tecNO_ENTRY` (L70-L75), non-owner `tecNO_PERMISSION` (L76-L77); else `tesSUCCESS`.
- L84-L143 `doApply`: missing owner `tefINTERNAL` (L87-L89); credentials sorted via `credentials::makeSorted` and rebuilt as sorted ledger array (L91-L100); modify replaces accepted credentials and updates entry (L102-L111), missing domain `tefINTERNAL` (L107-L108); create checks balance against reserve for owner count + 1, `tecINSUFFICIENT_RESERVE` (L114-L120), builds domain keylet from account + sequence (L122-L123), sets owner/sequence/credentials (L128-L130), owner-directory insert failure `tecDIR_FULL` (L131-L134), sets owner node (L136), increments owner count (L138), inserts entry (L139); returns `tesSUCCESS` (L142).

## Findings
- F1 (medium): modify is owner-only and credential issuers must exist at preclaim, but credential validity itself is not checked here — only issuer existence.
- F2 (low): create is reserve-gated for exactly one additional owned object; modify has no reserve check.
- F3 (low): stored credentials are canonicalised by sorting in doApply, so input order does not affect ledger state.
- F4 (info): zero domain id is malformed at preflight, while absent domain id means create — the two are distinguished.

## Claim-to-evidence index
- Feature gate: [source-derived] PermissionedDomainSet.cpp#L31-L35; cases credentials-feature-enabled, credentials-feature-disabled.
- Preflight array + zero id: [source-derived] PermissionedDomainSet.cpp#L37-L52; cases credentials-array-invalid, credentials-array-oversized, zero-domain-id, preflight-ok-create, preflight-ok-modify.
- Preclaim issuer/domain/owner: [source-derived] PermissionedDomainSet.cpp#L54-L81; cases missing-account, missing-credential-issuer, modify-missing-domain, modify-non-owner, modify-owner-ok, create-preclaim-ok.
- Credential sorting: [source-derived] PermissionedDomainSet.cpp#L91-L100; cases credentials-sorted, credentials-sorted-stable-input.
- Create reserve/dir/owner-count: [source-derived] PermissionedDomainSet.cpp#L114-L139; cases create-insufficient-reserve, create-exact-reserve-ok, create-dir-full, create-ok.
- Modify apply: [source-derived] PermissionedDomainSet.cpp#L102-L111; cases modify-apply-ok, modify-apply-domain-gone.
- Account deletion interaction: [source-derived] PermissionedDomainSet.cpp#L59-L60; case account-deletion-owner-gone. [unsupported] live deleted-account state.
- Resource exhaustion: [modelled] fee-bounded set count; cases resource-exhaustion-1000-sets, resource-exhaustion-fee-bound. [unsupported] live load test.
- Manifest integrity: [modelled] cases manifest-report.md, manifest-README.md, manifest-tamper-detected with full SHA-256 digests.

## Reproduction
`bash run_all.sh` verifies `evidence/SHA256SUMS` before regeneration, runs `harness/permissioneddomainset.py`, prints `harness=PASS`, regenerates and re-verifies the manifest. CI runs the same plus a tamper-abort job.
