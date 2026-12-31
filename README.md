<p align="center"><img src="mark.svg" width="90" alt="AssetGrid logo"></p>

# AssetGrid · IT Asset Management

[Open AssetGrid on GitHub Pages](https://vikram-pagadala.github.io/it-asset-management-system/) · [Workspace guide](GUIDE.md) · [Contribute](CONTRIBUTING.md)

An open-source, browser-local IT asset and stock workspace with ready-made checklists for laptops, networks, peripherals and operational handovers. Select an asset, pick a template, then record each manual check with one tap.

## Ten highlighted workflows

1. **Asset inventory:** devices, categories, model, sample serial reference, specification, location and status.
2. **Assignments and returns:** lifecycle transitions with local event history and holder validation.
3. **Ready-made IT checklists:** laptop onboarding, employee return, network inspection, quarterly maintenance and annual audit, with nine practical categories.
4. **Quick selections:** Pass, Fail, N/A, Pending; category All pass, Optional N/A, Clear and outstanding-only filtering.
5. **Checklist progress and completion:** progress counts, mandatory Pass checks, failure resolution and scoped reset.
6. **Accessories & stock:** inventory quantities and reorder alerts.
7. **Software license tracking:** sample seat entitlement, allocation and renewal monitoring.
8. **Procurement and warranty:** requests, ordered/received states, illustrative amounts and warranty dates.
9. **Repair, retirement and audit:** repair records, inventory audit plans and retirement history.
10. **Reports and teams:** dashboard metrics, CSV exports, employees, leave, shifts and illustrative payroll, generic WhatsApp draft templates.

## Start here

```sh
python3 -m http.server 8000
```

Open http://localhost:8000. In the Shared sample account card choose **Fill account details**, then **Open sample workspace →**. Sample email `admin@assetgrid.com` and password `Admin#9999`. This is a browser-local navigation gate, never secure authentication. The sample workspace cannot be used for real credentials or information. No third-party dependencies, backend, MDM connection, device scanner, payment, booking, actual payroll, or external data storage.

## Checklist design

Templates ship with device specifications, accessories, OS/patches, security/encryption/MDM, software entitlements, backups, connectivity, physical condition and handover/return checks. Required checks must Pass; every item must be reviewed and every Fail resolved before completion. Optional items may be N/A. Selections are kept separately by asset and template in browser localStorage. Category bulk selections require confirmation; Optional N/A does not mark a mandatory item N/A. A change reopens a completed checklist. CSV exports retain every status including Pending. No automated security validation is performed.

## Growth roadmap

Potential future enhancements include import validation, barcode/QR print labels, history filters, audit reconciliation, template customization, more detailed warranty reporting, shared accounts and permissions after a secure backend is designed. See open issues for scoped contributor tasks.

## Test

```sh
npm test
```

MIT license. Contributions are welcome using synthetic records only. Please avoid real employee details, device identifiers, secrets, passwords or access credentials.

Procurement figures are whole Indian rupees (INR / ₹). Procurement CSV exports label amounts `amount_inr`; the stored `cost` field and legacy programmatic export remain unchanged.

### Report workspace
Reports & export now includes inclusive date filters on purchased, event, expected, or checklist asset purchased dates; view filtered status totals, download escaped INR CSV, or use browser Print / Save PDF. Empty results disable export and print. Existing full collection exports remain available.

The public workspace uses a Dentora-inspired cobalt/slate design system with light/dark tokens, responsive navigation, illustrated IT operations hero, accessible controls, and data-driven reports. The server edition is a separate branch.
