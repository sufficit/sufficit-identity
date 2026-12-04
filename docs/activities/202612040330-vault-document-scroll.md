# Vault document scrolling

- [x] Inspect the live Vault document and the shared stylesheets.
- [x] Provide a visible native scrollbar for the Vault document on desktop.
- [x] Verify mouse-wheel scrolling, narrow layouts, and isolation from public sign-in.
- [x] Record the evidence and push the validated change.

Use the Vault's existing neutral palette and keep native document scrolling.
The shared stylesheet also loads on sign-in, so scope the rule to a Vault layout.

## Validation

The reported symptom was a missing scrollbar and ineffective mouse-wheel
scrolling on the live Vault. The live document could be scrolled by focusing a
lower control. The Genius bridge did not exercise physical mouse input.
The stylesheet now requests a native vertical scrollbar on desktop when a
Vault layout is present. Chromium gets a 12 px track under ordinary color
settings. Touch interfaces and the sign-in page keep their existing scrolling.

A Chromium fixture using the Vault stylesheet and overlay scrollbars enabled
reached the bottom with wheel events at 1440 and 390 px. The desktop viewport
reserved 12 px after the change. A sign-in fixture did not acquire the scrollbar
rule, and both widths fit horizontally. The Release solution built cleanly
with warnings treated as errors, and the 98 relevant tests passed in locked
package mode. The code change still requires production rollout.
