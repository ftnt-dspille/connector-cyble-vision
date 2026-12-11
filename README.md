# FortiSOAR Cyble Vision connector

Cyble Threat Intel is an integration which will help users to fetch Cyble's TAXII Feed service into Environment.

- Name `cyble-vision`, version 1.1.0
- Publisher: Community
- Category: Threat Intelligence
- `cs_approved`: false

## Configuration

| Field | Title | Type | Required |
|---|---|---|---|
| `server_url` | Server URL | text | yes |
| `token` | Token | password | yes |
| `verify_ssl` | Verify SSL | checkbox | no |

## Operations (10)

| Operation | Title | What it does |
|---|---|---|
| `fetch_indicators` | Fetch Indicators | Retrieves indicators based on the start time, end time and other parameters that you have specified. |
| `fetch_alerts` | Fetch Alerts | Retrieves alerts based on the start time, end time, limit, offset other parameters that you have specified. |
| `fetch_services` | Fetch Services | Retrieves services based on the start time, end time, limit, offset other parameters that you have specified. |
| `list_advisories` | List Advisories | fetch the list of advisories. |
| `get_advisory_details` | Get advisory details | Get advisory details using Advisory ID |
| `fetch_companies` | Fetch Companies | To retrieve users for company using the API endpoint. |
| `fetch_ip_details` | Fetch IP Details | retrieve detailed information about an IP address, including domain information, geolocation, SSL details, risk assessment, and more. |
| `add_comment_to_alert` | Add Comment to Alert | Add Comment to Alert |
| `fetch_cve_details` | Fetch CVE Details | Retrieve Common Vulnerability and Exposure (CVE) details |
| `make_generic_request` | Make Generic Request | Make a custom API request to Cyble Vision |

## Installation

Package the `cyble-vision` directory as a `.tgz` whose single top-level
directory is named `cyble-vision` (matching `info.json`), and import it through
**Content Hub > Manage > Import**. Because `cs_approved` is `false`, enable the appliance's custom-connector gate first.

## More in this repo

- [`docs/cyblevision.md`](docs/cyblevision.md)
- `cyble-vision/playbooks/`: sample playbooks shipped with the connector
