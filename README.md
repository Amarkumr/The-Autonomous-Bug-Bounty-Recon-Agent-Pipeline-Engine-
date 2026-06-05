# Autonomous Bug Bounty Recon Agent (Pipeline Engine)

This repository contains a Python master orchestration script that runs bash-based reconnaissance and exploitation commands sequentially, feeds outputs into a local LLM for context mapping, and branches execution using a graph-based algorithm.

## Features

- Graph-based execution loop with conditional branching
- Subprocess-driven execution of bash binaries
- Local LLM integration via `llama_cpp` when a model path is configured
- Apache-specific exploit branch triggered by detection of outdated Apache on port 8080
- Fallback heuristic flow when no local model is available

## Usage

1. Install dependencies:

```bash
pip install -r requirements.txt
```

2. Set a local model path (optional):

```bash
setx LOCAL_LLM_MODEL "C:\path\to\model.bin"
```

3. Run the master orchestration script:

```bash
python master_agent.py
```

## Notes

- This script expects a bash-compatible shell environment (`bash -lc`) on Windows, such as WSL, Git Bash, or Cygwin.
- It uses `nmap`, `curl`, and `nuclei` commands. Ensure those tools are installed and available in your environment.
- If no local LLM is configured, the script will use a lightweight fallback heuristic to decide branch behavior.
