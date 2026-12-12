# Akaunting 3.3.0 Items Import — Stored Cross-Site Scripting (CVE-2026-118368)

Akaunting version 3.3.0 suffers from a persistent cross-site scripting vulnerability in the Items Import functionality. A low-privileged user with the Manager role can import an item containing an HTML/JavaScript payload in the "name" field. Because the importer bypasses the `strip_tags()` sanitization applied during standard create/update operations, the payload is stored verbatim in the database and later rendered via Vue's `v-html` directive in the invoice/bill line-item component, leading to arbitrary script execution in the context of any user (including Administrators) who selects the item.

- **CVE:** CVE-2026-118368
- **Affected version:** Akaunting 3.3.0
- **Vulnerability class:** Stored / Persistent XSS (CWE-79)
- **Advisory:** [Packet Storm — Akaunting 3.3.0 Items Import Cross Site Scripting](https://packetstorm.news/files/id/242036)
- **Author:** Kaan Aydın ([kaanaydin2003@gmail.com](mailto:kaanaydin2003@gmail.com))

## Summary

| | |
|---|---|
| Privilege required | Manager (low-privileged) |
| Sink | Vue `v-html` directive, invoice/bill line-item component |
| Source | Items Import endpoint (`name` field) |
| Impact | Arbitrary JS execution in the session of any user who views/selects the imported item, including Administrators |

The standard item create/update flow sanitizes the `name` field with `strip_tags()`. The **import** path does not apply the same sanitization, so an HTML/JS payload submitted through import is persisted as-is. When that item is later referenced in an invoice or bill line item, the stored value is rendered with Vue's `v-html` (which renders raw HTML, unlike Vue's default text interpolation), executing the injected script in the browser of whoever views that invoice/bill — which can include a higher-privileged Administrator, making this a privilege-escalation-adjacent stored XSS.

## PoC

[`poc.py`](poc.py) is a generic, reusable stored-XSS PoC for this class of "import bypasses sanitization, edit/view page renders it back" bug. It is not hardcoded to a single Akaunting install; pass the URLs/fields as CLI arguments.

```bash
python poc.py \
  --import-url http://target.example.com/1/sales/invoices/import \
  --edit-url http://target.example.com/1/sales/invoices/7/edit \
  --field-name status \
  --payload "\"><img src=x onerror=alert(1)>"
```

Or point it at a saved HTML page (e.g. the import form saved from the browser) and it will try to auto-detect the import URL, field names, and CSRF token:

```bash
python poc.py --html-source saved_import_form.html --cookie "session=abc123"
```

Options: `--extra-field key=value` (repeatable, for other required form fields), `--csrf-token`, `--header Name:Value` (repeatable), `--data-format form|json`.

**This script performs a real HTTP request against the URL you supply.** Use it only against a system you own or are explicitly authorized to test.

## Disclosure

Reported and assigned CVE-2026-118368; published via Packet Storm: https://packetstorm.news/files/id/242036
