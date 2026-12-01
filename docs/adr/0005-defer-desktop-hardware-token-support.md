# 0005. Defer desktop hardware-token support

- Status: Accepted
- Date: 2026-12-01

## Context

The desktop YubiKey HMAC-SHA1 adapter used `challenge_response` with its
experimental `nusb` backend. Version 0.5.46 calls `DeviceInfo::busnum()`, a
Linux-only API, and fails to compile on macOS. Shipping hardware-token support
also requires platform-specific USB dependencies and physical hardware testing.
The current desktop scope prioritizes password/keyfile vaults and biometric
quick-unlock.

## Decision

Remove the desktop USB adapter, YubiKey unlock controls, hardware dependency
injection, and USB dependencies. Retain `ChallengeResponseProvider`, the KDBX
`ChallengeResponseKey` interface, composite-key handling, and their portable
tests for potential future adapters. This narrows the desktop feature scope
without changing the two-tier boundary in ADR 0002.

## Consequences

The desktop no longer opens or creates vaults requiring hardware
challenge-response. Users must open those vaults with a compatible password
manager. Existing hardware-bound biometric enrollments fail explicitly; the
hardware component is never silently omitted. Password/keyfile biometric
enrollments remain compatible.

Reintroducing hardware-token support requires a separate scope decision,
working USB backends on supported platforms, and hardware validation.
