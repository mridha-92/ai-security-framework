# AI Security Framework

An AI-powered automated security testing framework focused on detecting vulnerabilities in password reset flows and authentication bypass mechanisms.

## Features

- **Intelligent Discovery**: Automatically maps authentication workflows using deep spidering, OpenAPI/Swagger parsing, and GraphQL introspection
- **Multi-Layer Scanning**: Token analysis, rate limiting tests, logic vulnerability detection, header injection, and session handling
- **AI-Enhanced Detection**: Machine learning for anomaly detection, pattern recognition, and vulnerability classification
- **Safe Exploit Generation**: Generates proof-of-concept exploits with safety guards and risk assessment
- **Comprehensive Reporting**: Multi-format reports with executive summaries, compliance mapping, and remediation guidance
- **Scalable Architecture**: Async I/O with dynamic worker pools, distributed caching, and containerized deployment

## Quick Start

### Installation

```bash
pip install -r requirements.txt
```

### Basic Usage

```python
from src.core.engine import ScanEngine
from src.core.orchestrator import Orchestrator

engine = ScanEngine(max_workers=50)
orchestrator = Orchestrator(engine=engine)

import asyncio
async def run():
    task_id = await orchestrator.run_scan("https://example.com", profile="default")
    status = await orchestrator.get_progress(task_id)
    results = await orchestrator.get_results(task_id)
    print(results)

asyncio.run(run())
```

### API Server

```bash
uvicorn src.api:app --host 0.0.0.0 --port 8000
```

```bash
curl -X POST "http://localhost:8000/api/v1/scan" \
  -H "Content-Type: application/json" \
  -d '{"target": "https://example.com", "profile": "default"}'
```

### Docker Deployment

```bash
docker-compose up -d
```

## Architecture

```
src/
├── core/          # Scan engine, orchestrator, state machine
├── discovery/     # Endpoint scanning, parameter analysis, flow mapping
├── scanners/      # Token, rate limit, logic, header, session analysis
├── ai/            # ML models, anomaly detection, pattern recognition
├── cache/         # Multi-layer caching (memory, disk, Redis)
├── exploit/       # PoC generation, safety controls
├── report/        # Report generation, templates
└── utils/         # Network, crypto, validation utilities
```

## Scanning Profiles

| Profile | Description |
|---------|-------------|
| `default` | Balanced scan covering all modules |
| `full` | Comprehensive scan with deeper analysis |
| `quick` | Fast scan of critical endpoints only |
| `passive` | Read-only information gathering |
| `auth_only` | Focused on authentication bypass testing |

## Configuration

See `config/default.yaml` for all configuration options. Override with environment variables or custom YAML files.

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/v1/scan` | Start a new scan |
| GET | `/api/v1/scan/{id}/status` | Get scan progress |
| GET | `/api/v1/scan/{id}/report` | Download scan report |
| GET | `/api/v1/scan/{id}/cancel` | Cancel a scan |
| GET | `/api/v1/metrics` | Framework metrics |
| GET | `/health` | Health check |

## Testing

```bash
pytest tests/ -v --cov=src
```

## CI/CD Integration

```yaml
# .github/workflows/security-scan.yml
name: Security Scan
on:
  push:
    branches: [main]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run AI Security Framework
        run: |
          docker run ai-security-framework scan \
            --target ${{ secrets.STAGING_URL }} \
            --profile full \
            --output ./results
      - name: Upload Results
        uses: actions/upload-artifact@v3
        with:
          name: scan-results
          path: ./results
```

## License

MIT
