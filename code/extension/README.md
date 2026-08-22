# MailFlow Chrome extension

> **Owned by the extension developer.** This directory is not modified by the
> backend/dashboard work. See [`docs/API.md`](../../docs/API.md) for the contract.

The extension is the employee-side client. It adds a **Scan with MailFlow**
control to Gmail, sends the single message the user selected to the backend, and
renders the risk band with its reasons.

## What it needs from the backend

One endpoint:

```
POST /api/v1/scan
```

Send the message the user chose. Get back a score, a band, and the list of
reasons. Full request and response shapes, plus a working `curl` example, are in
[`docs/API.md`](../../docs/API.md).

## Local backend

```bash
cd code/backend && ./run.sh      # http://127.0.0.1:8000
```

CORS is open for `chrome-extension://*` in development.
