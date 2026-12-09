// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Copyright 2026 Hard Keel (https://hardkeel.com)
// The keys a herd list must be signed with. Hard Keel's real signing keys go in HERD_KEYS when the herd
// server exists; their private halves never touch this repo or the server that takes reports.
//
// TEST_BUILD copies also trust a test key, so the herd warnings can be tried on a laptop before the
// server exists. Its private half is here on purpose: it protects nothing, and release builds set
// TEST_BUILD to false, which removes it from the trusted list.
export const TEST_BUILD = false;

export const HERD_KEYS = [];

export const TEST_KEY = {
  id: "test-2026-12",
  ed25519: "MCowBQYDK2VwAyEA/Zcm1SFbW0HIub1hqp5kjtINKYymEj+GEDMXwrJpdkA=",
  mldsa65: null,
  ed25519Private: "MC4CAQAwBQYDK2VwBCIEIKXZlFmy3Tl5ZNquL9J/J/VSNyN/thIxMdfK5RmOz1YF",
};

/** The keys this copy trusts. Release builds: Hard Keel's only, and both signatures required. */
export const trustedKeys = () => (TEST_BUILD ? [...HERD_KEYS, TEST_KEY] : HERD_KEYS);
export const requirePq = () => !TEST_BUILD;
