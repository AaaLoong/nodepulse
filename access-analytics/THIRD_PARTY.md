# Source provenance

The accessanalytics and accessgeo packages derive from the GPLv3 3x-ui access analytics integration, with exact-client filtering fixes and tests. The upstream panel base is 3x-ui v3.11.0. Application rules retain their source revision and license. IP2Region parsing retains its original notice and license. No production database or credentials are included. See the repository root THIRD_PARTY.md for source and redistribution notices.

This service is reached only through a filesystem-protected Unix socket. NodePulse applies its administrator-session authorization before forwarding requests. Statistics use a separate database; quota accounting is not modified.
