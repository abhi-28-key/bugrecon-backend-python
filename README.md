# BugRecon Backend

FastAPI backend for BugRecon - Advanced reconnaissance automation tool for bug bounty hunters.

## Features

- **Subfinder Integration**: Subdomain enumeration
- **GAU Integration**: URL discovery from various sources
- **WHOIS Lookup**: Domain registration information
- **PyHttpx Scanning**: Advanced HTTP scanning capabilities
- **CORS Enabled**: Frontend integration ready

## API Endpoints

- `GET /api/subfinder` - Subdomain enumeration
- `GET /api/gau` - URL discovery
- `GET /api/whois` - WHOIS information
- `POST /api/pyhttpx/scan` - HTTP scanning
- `GET /api/pyhttpx/history` - Scan history
- `GET /api/test-requests` - Test endpoint

## Setup

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Run the server:**
   ```bash
   python app.py
   ```

3. **Access the API:**
   - Local: http://localhost:8000
   - API Docs: http://localhost:8000/docs

## Deployment

### Railway
1. Connect your GitHub repository
2. Railway will auto-detect Python
3. Set environment variables if needed
4. Deploy!

### Render
1. Create new Web Service
2. Connect GitHub repository
3. Build Command: `pip install -r requirements.txt`
4. Start Command: `python app.py`

### Heroku
1. Create `Procfile`:
   ```
   web: python app.py
   ```
2. Deploy via Heroku CLI or GitHub integration

## Environment Variables

- `WHOIS_API_KEY` - WHOIS XML API key
- `VIRUSTOTAL_API_KEY` - VirusTotal API key
- `SECURITYTRAILS_API_KEY` - SecurityTrails API key

## Dependencies

- FastAPI
- Uvicorn
- Requests
- BeautifulSoup4
- Aiohttp
- Playwright
- Python-whois 