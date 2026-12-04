# Management navigation with SUI

- [x] Confirm the current route matching, permission filtering, and sidebar design.
- [x] Adopt SUI navigation links and groups in the existing Management sidebar.
- [x] Verify the component integration and responsive navigation against the published SUI package.
- [x] Record the validation and update the consumer migration plan.

The Management UI design guide specifies the charcoal sidebar, 44 px link
targets, and the active-route treatment. Use the existing SUI disclosures for
module sections, initially expanded. Keep Overview and Settings as standalone
links, and keep Management's responsive shell and module filtering.

## Result and validation

Management uses `SUINavLink` for Overview, modules, and Settings, and
`SUINavGroup` for module sections. Sections start expanded. The mobile
drawer closes after selecting a link and on Escape. Operating a section
disclosure keeps the drawer open. The home link uses the configured
management base path and exact matching.

The Release solution build passed with warnings treated as errors. The
suite passed 2,355 tests with the published SUI package in locked mode.
The browser check ran on the authenticated local Management test host at
1440 and 390 px. It covered exclusive active-route matching, disclosure
by keyboard and touch-sized controls, closing after navigation, Escape
and focus restoration, and horizontal overflow. The browser used
synthetic management data. The package locks were unchanged.

Design reference: [Management UI](../design/DESIGN-MANAGEMENT-UI.md).
