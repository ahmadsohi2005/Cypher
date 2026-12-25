# Cypher

Cypher is a cybersecurity dashboard that provides network tools, URL scanning, OSINT information, log analysis, and basic incident response support in one application.

## About

Cypher helps users investigate websites, IP addresses, domains, email addresses, network targets, and security logs. The project includes a React frontend and a FastAPI backend with Supabase authentication.

It is intended for authorized security testing, education, blue-team analysis, and defensive research.

## Features

- Check whether a host is reachable
- Discover active hosts on an IP range
- Scan common network ports
- Look up DNS records and WHOIS information
- Inspect MAC addresses and SSL certificates
- Calculate CIDR network ranges
- Scan URLs with VirusTotal and AlienVault OTX
- Analyze suspicious URLs for typosquatting and phishing patterns
- Gather OSINT information for domains, IP addresses, and email addresses
- Analyze Apache logs, SSH logs, firewall logs, Windows events, JSON logs, XML logs, and EVTX files
- Detect SQL injection, XSS, path traversal, suspicious processes, and brute-force activity
- Generate a list of MITRE ATT&CK mappings for supported detections
- Calculate file hashes
- Follow incident response checklists
- Save investigation history for each Supabase user

## Technologies

- React
- Vite
- Tailwind CSS
- Framer Motion
- Axios
- FastAPI
- Python
- Supabase
- VirusTotal
- AlienVault OTX

## Requirements

- Node.js
- npm
- Python 3.11 or newer
- A Supabase project
- Optional API keys for VirusTotal, AlienVault OTX, AbuseIPDB, and MAC vendor lookup

## Setup

### 1. Clone the project

```powershell
git clone https://github.com/ahmadsohi2005/Cypher.git
cd Cypher
```

### 2. Start the backend

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `backend/.env` and enter the required Supabase and API key values.

### 3. Start the frontend

Open a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open `frontend/.env.development` or create `frontend/.env.local` and set:

```dotenv
VITE_API_URL=http://127.0.0.1:8000
VITE_SUPABASE_URL=your_supabase_project_url
VITE_SUPABASE_ANON_KEY=your_supabase_anon_key
```

The application should open at `http://localhost:5173`.

## How It Works

The React frontend provides the user interface and sends requests to the FastAPI backend.

Supabase handles account login, sign-up, password recovery, and session management. Most backend tools require a valid Supabase login session.

The backend performs network checks, queries external threat intelligence services, analyzes logs, and returns results to the frontend.

The frontend displays the results in separate tools and saves a short investigation history for each logged-in user.

## Main Modules

### Network Diagnostics

Provides ping, port scanning, traceroute, DNS lookup, WHOIS lookup, MAC vendor lookup, subnet calculation, and SSL certificate inspection.

### URL Scanner

Checks URLs using VirusTotal and AlienVault OTX. It also checks SSL details and looks for possible typosquatting or phishing patterns.

### OSINT Recon

Collects information about domains, IP addresses, and email addresses using public DNS, RDAP, threat intelligence, and other external services.

### SIEM Log Analyzer

Analyzes pasted log text or uploaded log files for suspicious activity. It can accept logs up to 25 MB and also supports EVTX files.

### DFIR and Response

Calculates file hashes in the browser and provides response checklists for suspicious endpoints, account compromise, and suspicious files.

## Tests

Run the backend tests from the backend folder:

powershell
cd backend
.\venv\Scripts\Activate.ps1
python -m unittest discover -s tests -v


## Security Notice

Do not use Cypher to scan or test systems without permission. External API results may be incomplete or unavailable, and findings should be manually verified before taking action.

## Links

- [GitHub Repository](https://github.com/ahmadsohi2005/Cypher)
