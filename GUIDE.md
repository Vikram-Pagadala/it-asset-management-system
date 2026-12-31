# AssetGrid workspace guide

1. **Enter the workspace.** In the Shared sample account card click Fill account details. The masked password and email populate, but the login remains closed. Select Open sample workspace → to enter. This is sample access, not secure authentication.
2. **Overview.** See asset counts, assigned/in-stock status, completed checklist counts, renewal alerts and low stock. Use the status cards or sidebar to jump to a workflow. The date-window fixture is January 2027.
3. **Asset inventory.** Click + Add record; choose a category and enter synthetic model/specification/location and valid purchase/warranty dates. Search and sort. Use Edit to change device details. Use Assign, Return, Send for repair, Repair complete or Retire where available to change lifecycle state; provide a sample note and event date. Lifecycle history has a separate read-only record.
4. **IT checklists.** Open IT checklists from the sidebar, select one asset and one of the five preloaded templates. Default options are Pending. Tap Pass, Fail, N/A or Pending against each item. All pass requires manual review confirmation. Optional N/A skips mandatory items; Clear resets only that category. Outstanding only filters incomplete or failed checks. Progress updates after each selection, and mandatory items must Pass before completion. Mark checklist complete is enabled only when all checks are reviewed and all failures resolved. Export checklist CSV retains every item/status; Reset this checklist affects only the chosen asset/template. Reload keeps local records if storage is available.
5. **Accessories & stock.** Use Add record, Edit, quantity and reorder fields. Low stock appears on the dashboard.
6. **License, procurement and repair.** Add or edit sample seat counts/dates and procurement status; record repair and audit plans. License allocations cannot exceed seats. Device status changes are made via Asset inventory, not a repair ticket.
7. **Staff & payroll.** Open the Staff & payroll button above the page for sample employees, leave requests, shifts and illustrative payroll. No real pay computation or transfer.
8. **Reports & export.** Export CSV for a collection; checklist CSV is in its own screen. Use WhatsApp drafts for generic opt-in messaging—copy or choose a recipient in WhatsApp yourself. No automatic sharing.
9. **Appearance and guide.** Choose Light, Dark or System in the header and use the theme toggle. Explore guide opens the control-specific tour. Reset sample asset records in Settings preserves the separate workforce workspace.

Procurement figures are whole Indian rupees (INR / ₹). Procurement CSV exports label amounts `amount_inr`; the stored `cost` remains unchanged.

Open Reports & export, choose the report and inclusive date range, then Export report CSV or Print / Save PDF. Checklist reports use the asset purchased date because no review date is stored. Full collection CSV remains separate.
