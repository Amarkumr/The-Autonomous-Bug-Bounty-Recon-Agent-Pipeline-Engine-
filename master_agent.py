import json
import os
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

try:
    from llama_cpp import Llama
except ImportError:
    Llama = None


class LocalLLM:
    def __init__(self, model_path: Optional[str] = None, n_ctx: int = 2048):
        self.model_path = model_path or os.environ.get("LOCAL_LLM_MODEL")
        self.n_ctx = n_ctx
        self.llm = None
        if self.model_path and Llama is not None:
            self.llm = Llama(model_path=self.model_path, n_ctx=self.n_ctx)

    def is_available(self) -> bool:
        return self.llm is not None

    def generate(self, prompt: str, max_tokens: int = 256) -> str:
        if self.llm:
            response = self.llm.create(prompt=prompt, max_tokens=max_tokens, temperature=0.2)
            return response.choices[0].text.strip()
        return self._fallback(prompt)

    def _fallback(self, prompt: str) -> str:
        if "open port 8080" in prompt.lower() or "apache" in prompt.lower():
            return "Detected outdated Apache on port 8080; recommend Apache-specific Nuclei templates."
        if "outdated apache" in prompt.lower():
            return "Apache outdated. Targeted exploit templates are the right branch."
        return "No strong exploit-specific signals found; continue with general reconnaissance and payload discovery."

    def summarize(self, text: str) -> str:
        prompt = f"Summarize the relevant security signals from the following output:\n\n{text}\n\nSummary:"
        return self.generate(prompt)

    def decide_branch(self, text: str) -> str:
        prompt = (
            "Analyze the scan output and decide whether to branch to apache-specific exploitation or general payload delivery. "
            "Return exactly one of: APACHE_SPECIFIC, GENERAL_BRUTE_FORCE, CONTINUE_RECON.\n\nOutput:\n" + text
        )
        decision = self.generate(prompt)
        if "apache" in decision.lower():
            return "APACHE_SPECIFIC"
        if "general" in decision.lower() or "brute" in decision.lower():
            return "GENERAL_BRUTE_FORCE"
        return "CONTINUE_RECON"


@dataclass
class ExecutionNode:
    name: str
    commands: List[str]
    agent_label: str
    transitions: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, str] = field(default_factory=dict)


class GraphBasedExecutionLoop:
    def __init__(self, llm: LocalLLM):
        self.llm = llm
        self.nodes: Dict[str, ExecutionNode] = {}
        self.history: List[Dict[str, str]] = []

    def add_node(self, node: ExecutionNode) -> None:
        self.nodes[node.name] = node

    def run_shell_command(self, command: str) -> str:
        if os.name == "nt":
            shell_command = ["bash", "-lc", command]
        else:
            shell_command = ["bash", "-lc", command]

        print(f"[EXECUTOR] Running: {command}")
        try:
            completed = subprocess.run(
                shell_command,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
        except FileNotFoundError:
            raise RuntimeError(
                "Bash is not available in the current PATH. Install WSL/Cygwin/ Git Bash or run this script from a bash-capable environment."
            )

        output = completed.stdout.strip() + "\n" + completed.stderr.strip()
        return output.strip()

    def execute_node(self, node_name: str) -> Optional[str]:
        node = self.nodes.get(node_name)
        if not node:
            raise KeyError(f"Execution node '{node_name}' is not defined.")

        full_output = []
        for command in node.commands:
            output = self.run_shell_command(command)
            full_output.append(output)
            time.sleep(0.2)

        combined = "\n---\n".join(full_output)
        summary = self.llm.summarize(combined)
        print(f"[AGENT {node.agent_label}] Summary:\n{summary}\n")

        self.history.append({
            "node": node.name,
            "agent": node.agent_label,
            "output": combined,
            "summary": summary,
        })

        return combined

    def next_node(self, current_output: str, node: ExecutionNode) -> Optional[str]:
        decision = self.llm.decide_branch(current_output)
        print(f"[AGENT {node.agent_label}] Decision: {decision}")

        if decision in node.transitions:
            return node.transitions[decision]

        if "default" in node.transitions:
            return node.transitions["default"]

        return None

    def run(self, start_node: str) -> None:
        current = start_node
        while current:
            print(f"\n[GRAPH] Executing node: {current}")
            output = self.execute_node(current)
            node = self.nodes[current]
            current = self.next_node(output, node)
            if current:
                print(f"[GRAPH] Next node: {current}\n")

        print("[GRAPH] Execution complete.")


def build_execution_graph(llm: LocalLLM) -> GraphBasedExecutionLoop:
    graph = GraphBasedExecutionLoop(llm)

    graph.add_node(
        ExecutionNode(
            name="recon_initial",
            agent_label="ReconAgent",
            commands=[
                "nmap -p 1-1024 -sV --open localhost | tee /tmp/recon_initial.txt",
            ],
            transitions={
                "APACHE_SPECIFIC": "apache_detection",
                "GENERAL_BRUTE_FORCE": "general_exploit",
                "CONTINUE_RECON": "service_analysis",
                "default": "service_analysis",
            },
        )
    )

    graph.add_node(
        ExecutionNode(
            name="service_analysis",
            agent_label="AgentB",
            commands=[
                "nmap -p 8080 -sV --script=http-title,http-server-header localhost | tee /tmp/service_analysis.txt",
            ],
            transitions={
                "APACHE_SPECIFIC": "apache_exploit",
                "GENERAL_BRUTE_FORCE": "general_exploit",
                "CONTINUE_RECON": "general_exploit",
                "default": "general_exploit",
            },
        )
    )

    graph.add_node(
        ExecutionNode(
            name="apache_detection",
            agent_label="ApacheProbe",
            commands=[
                "curl -I localhost:8080 | grep -i Server || true",
                "nmap -p 8080 --script=http-server-header localhost | tee /tmp/apache_detection.txt",
            ],
            transitions={
                "APACHE_SPECIFIC": "apache_exploit",
                "default": "apache_exploit",
            },
        )
    )

    graph.add_node(
        ExecutionNode(
            name="apache_exploit",
            agent_label="ApacheExploitAgent",
            commands=[
                "nuclei -t cves/ -t vulnerabilities/apache -o /tmp/apache_exploit_results.txt || true",
                "cat /tmp/apache_exploit_results.txt || true",
            ],
            transitions={
                "default": None,
            },
        )
    )

    graph.add_node(
        ExecutionNode(
            name="general_exploit",
            agent_label="PayloadAgent",
            commands=[
                "nuclei -t cves/ -t vulnerabilities/ -o /tmp/general_exploit_results.txt || true",
                "cat /tmp/general_exploit_results.txt || true",
            ],
            transitions={
                "default": None,
            },
        )
    )

    return graph


def main() -> int:
    llm_model = os.environ.get("LOCAL_LLM_MODEL")
    if not llm_model:
        print(
            "[WARNING] No LOCAL_LLM_MODEL defined. The script will use a lightweight fallback heuristic rather than a true local model."
        )

    llm = LocalLLM(model_path=llm_model)
    if llm_model and not llm.is_available():
        print("[ERROR] Local LLM model path provided, but llama_cpp is unavailable. Install llama-cpp-python.")
        return 1

    graph = build_execution_graph(llm)
    graph.run(start_node="recon_initial")
    print("[DONE] Master graph execution finished.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
