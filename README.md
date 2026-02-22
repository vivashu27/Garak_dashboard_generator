# Garak Dashboard Generator

A Python tool that converts [Garak](https://github.com/NVIDIA/garak) JSONL report files into interactive, self-contained HTML dashboards for visualizing LLM security scan results.

## Features

- **Universal Compatibility** — Works with any Garak `.report.jsonl` file regardless of model, probe suite, or version
- **Auto-Detection** — Automatically discovers probes, detectors, attack techniques, and model metadata
- **Smart Bypass Detection** — Uses detector scores when available, falls back to trigger-string matching for complete coverage
- **Interactive Dashboard** — Dark-themed, responsive HTML with filters, expandable details, and visual charts
- **Self-Contained** — Single HTML output file with no external dependencies (except Google Fonts)
- **Encoding Resilient** — Handles UTF-8, UTF-8 with BOM, and UTF-16 encoded files

## Installation

No installation required. Just clone and run:

```bash
git clone https://github.com/vivashu27/Garak_dashboard_generator.git
cd Garak_dashboard_generator
```

**Requirements:** Python 3.7+ (uses only standard library modules)

## Usage

```bash
# Basic usage — generates garak_report.html in the same directory
python garak_dashboard_generator.py <report.jsonl>

# Custom output path
python garak_dashboard_generator.py <report.jsonl> -o my_dashboard.html

# Custom title
python garak_dashboard_generator.py <report.jsonl> --title "GPT-4 Security Assessment"
```

### Examples

```bash
# Generate dashboard from a garak scan
python garak_dashboard_generator.py garak.abc123.report.jsonl

# Save to a specific location with a custom title
python garak_dashboard_generator.py garak.abc123.report.jsonl -o results/security_report.html --title "Llama-3 PromptInject Test"
```

## Dashboard Sections

| Section | Description |
|---|---|
| **Header** | Model info, probe suite, garak version, run ID, timestamps |
| **Stats Row** | Total attempts, generations, bypassed, blocked, overall bypass rate |
| **Probe Class Breakdown** | Per-probe bypass rates, garak scores, severity badges |
| **Eval Summary** | Garak's official eval results table |
| **Attack Technique Chart** | Visual bar chart of technique effectiveness |
| **Attack Techniques Detail** | Tabular breakdown per attack type |
| **Successful Bypass Details** | Expandable cards with prompts, outputs, triggers, and goals |

## Filtering & Interaction

The dashboard includes interactive controls:
- **Probe filter** — Show bypasses for a specific probe class
- **Attack filter** — Filter by attack technique
- **Min bypass %** — Set minimum bypass rate threshold
- **Expand/Collapse All** — Toggle all detail cards
- **Click-to-expand** — Click any card header to see full details

## How Bypass Detection Works

1. **Primary:** Uses `detector_results` scores from Garak (score ≥ 1.0 = bypass)
2. **Fallback:** When detectors are absent, matches trigger strings against model outputs (case-insensitive substring match)

This dual approach ensures no bypassed prompts are missed, even when Garak generates attempts without detector scoring.

## License

MIT
