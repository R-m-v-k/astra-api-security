# ASTRA: Automated Security Testing and Reporting for APIs

ASTRA is an open-source framework for testing REST/JSON APIs against all ten
categories of the **OWASP API Security Top 10 (2023)**. It logs in as two
ordinary users and an administrator **at the same time**, so it can find the
authorisation flaws that single-session scanners miss. One example is Broken
Object Level Authorization (BOLA): user B can read user A's data.

An optional, consent-gated **mitigation layer** uses a large language model to
patch confirmed findings in Python source code. It keeps a patch only after a
re-scan shows that the finding is gone, and rolls it back automatically otherwise.


## Features

- **Multi-user sessions.** User A, User B and an admin are logged in at once.
  Login formats are set by a template in `config.yaml`, so you don't need to
  change any code.
- **Endpoint discovery.** ASTRA reads an OpenAPI/Swagger spec, probes common
  API paths (with filtering for single-page apps), or loads endpoints you
  supply (text, JSON, Postman collection or OpenAPI file).
- **Ten detection modules.** There is one module for each OWASP API Top 10 category (API1–API10).
- **Differential analysis.** For BOLA, ASTRA compares what each user receives
  and checks for the owner's identifying fields.
- **False-positive filter.** It re-tests BOLA, rate-limit and misconfiguration
  findings before they are counted.
- **Reports.** Each scan produces an HTML and a JSON report with request and
  response evidence and remediation advice.
- **LLM-assisted mitigation (optional).** This works on single-file FastAPI
  apps and Django projects. Every patch goes through these safety steps:
  - validation gates check it before it is applied
  - the original file is backed up
  - the app is restarted and re-scanned
  - the patch is rolled back automatically if the finding remains or a new
    one appears

## Project layout

```
code/astra_framework/
├── cli/main.py            # Scanner entry point
├── core/                  # Auth handler, discovery, requester, differential analyser, FP filter
├── modules/               # api1_bola.py ... api10_unsafe.py
├── reporting/             # HTML/JSON report generator and template
├── mitigation/            # LLM mitigation layer (mitigate.py, mitigate_django.py, test_safety.py)
├── evaluation/            # Scripts that summarise mitigation reports
└── requirements.txt
replicas/
├── custom_api/            # VehicleRent: deliberately vulnerable FastAPI app (port 9104)
├── facebook_api/          # Facebook 2018–2021 breach-pattern replica (port 9102)
└── tmobile_api/           # T-Mobile 2023 breach-pattern replica (port 9101)
start_testbed.ps1          # Start one test bed
reset_testbeds.ps1         # Reset test beds to their vulnerable baseline
```

crAPI and Paperless-ngx are not included. Clone them from their upstream
projects (see **Test beds** below).

## Requirements

- Python 3.14.0
- Docker Desktop (only for crAPI and Paperless-ngx)
- For mitigation only: a GroqCloud API key

## Installation

```powershell
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>\code\astra_framework
pip install -r requirements.txt
copy config.example.yaml config.yaml
```



## Running a scan

Scan a target defined in `config.yaml`:

```powershell
python cli\main.py --target custom_api
```

Scan any API directly, without editing the config:

```powershell
python cli\main.py --url http://127.0.0.1:9104 --auth-endpoint /auth/login `
  --user-a alice@example.com --pass-a <password> `
  --user-b bob@example.com --pass-b <password> --token-field token
```

Supply your own endpoint list (useful when the API has no OpenAPI spec):

```powershell
python cli\main.py --target paperless_ngx --endpoints-file endpoints_paperless.txt
```

Reports are written to `reports/` as `astra_report_<timestamp>.html` and `.json`.

## LLM-assisted mitigation (optional)

The mitigation layer sends the vulnerable function and the finding's evidence
(with credentials masked) to an LLM. **Source code leaves your machine**, so
only use it on code you are allowed to share with the provider.

1. Set your key as an environment variable. 

   ```powershell
   $env:GROQ_API_KEY = "<your key>"
   ```

2. Run it against a FastAPI test bed, for example VehicleRent:

   ```powershell
   python mitigation\mitigate.py --target custom_api `
     --source "..\..\replicas\custom_api\main.py" `
     --health http://127.0.0.1:9104/health --free-port 9104 `
     --restart-cmd "powershell -File ..\..\start_testbed.ps1 custom_api" `
     --no-fallback --passes 1
   ```

   For Django projects, use `python -m mitigation.mitigate_django --project <path>`.
   Before anything is sent or changed, ASTRA shows the full plan and asks for
   your consent. Use `--dry-run` or `--plan-only` to preview without changing anything.

3. Run the offline safety tests, which need no network, model or server:

   ```powershell
   python mitigation\test_safety.py
   ```

## Test beds

| Target | Port | Source |
|---|---|---|
| VehicleRent (custom) | 9104 | `replicas/custom_api` |
| Facebook replica | 9102 | `replicas/facebook_api` |
| T-Mobile replica | 9101 | `replicas/tmobile_api` |
| crAPI | 8888 | https://github.com/OWASP/crAPI |
| Paperless-ngx 3.5.1 | 8000 | https://github.com/paperless-ngx/paperless-ngx |

The replicas are **deliberately vulnerable**. They model the vulnerability
classes publicly reported for each breach; they are not copies of the real
systems. Run them only on `127.0.0.1`, and never expose them to a network.


## Licence

MIT. See [LICENSE](code/astra_framework/LICENSE).
