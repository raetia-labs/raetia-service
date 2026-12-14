//! Verified-entity identity sources.
//!
//! Phase A ships two authorities:
//!   - **GLEIF** — public LEI lookup. The regulated-sector story.
//!   - **OpenCorporates** — public company-register lookup, from which Raetia
//!     derives a **P-LEI** for the ~99% of registered entities without an LEI.
//!     The SME / broad-coverage story.
//!
//! vLEI (KERI/ACDC via GLEIF QVIs) is deliberately not in Phase A — issuance
//! is a multi-week QVI process and is left for Phase A+/B.

pub mod gleif;
pub mod opencorporates;
