# Isolated synthetic CI check (temporary)

This page exists only for a temporary pull request that checks the ProbeBox CI workflow on a
synthetic, isolated fixture. It contains no project documentation or real data.

The fixture runs ProbeBox against a deterministic local mock bound to loopback (`127.0.0.1`) with
ProbeBox's built-in zero-token scripted model. No external target, real agent, real model,
credential or repository secret is used.

A change confined to this file is a documentation-only change, so the ProbeBox workflow must skip
the scan and leave the pull request without a scan comment.
