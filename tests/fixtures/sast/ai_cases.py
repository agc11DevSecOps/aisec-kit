# SPDX-FileCopyrightText: 2026 Alberto Galán (Neocupsec)
# SPDX-License-Identifier: Apache-2.0
# Synthetic cases for the kit's own SAST rules (rules/sast/aisec). Never run.
# "ruleid: X" on the line above means rule X must fire on the next line; "ok: X" means it must not.
import os
import subprocess
import ollama
import torch
from flask import Flask, request
from langchain_experimental.tools import PythonREPLTool
from mcp.server import MCPServer
from openai import OpenAI
from transformers import AutoModel

client = OpenAI()
app = Flask(__name__)
mcp = MCPServer("demo")


def run_generated_code(task):
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": task}])
    code = reply.choices[0].message.content
    # ruleid: aisec-llm-output-to-code-execution
    exec(code)


def run_generated_command(task):
    answer = ollama.chat(model="m", messages=[{"role": "user", "content": task}])
    # ruleid: aisec-llm-output-to-code-execution
    subprocess.run(answer["message"]["content"], shell=True)


def fixed_command():
    # ok: aisec-llm-output-to-code-execution
    subprocess.run(["ls", "-l"])


def generated_sql(cur, question):
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": question}])
    # ruleid: aisec-llm-output-to-sql
    cur.execute(reply.choices[0].message.content)


def bound_sql(cur, user_id):
    # ok: aisec-llm-output-to-sql
    cur.execute("SELECT * FROM t WHERE id = ?", (user_id,))


def load_models():
    # ruleid: aisec-trust-remote-code
    a = AutoModel.from_pretrained("org/model", revision="0123abc", trust_remote_code=True)
    # ruleid: aisec-unpinned-model-download
    b = AutoModel.from_pretrained("org/model")
    # ok: aisec-unpinned-model-download
    c = AutoModel.from_pretrained("org/model", revision="0123abc")
    # ruleid: aisec-torch-load-unsafe
    d = torch.load("weights.pt")
    # ok: aisec-torch-load-unsafe
    e = torch.load("weights.pt", weights_only=True)
    return a, b, c, d, e


def build_agent():
    # ruleid: aisec-agent-dangerous-tool
    return [PythonREPLTool()]


@mcp.tool()
def run_report(name: str) -> str:
    # ruleid: aisec-mcp-tool-shell
    return subprocess.check_output("report " + name, shell=True).decode()


@mcp.tool()
def safe_report(name: str) -> str:
    # ok: aisec-mcp-tool-shell
    return subprocess.check_output(["report", name]).decode()


@app.post("/chat")
def chat():
    persona = request.args.get("persona")
    return client.chat.completions.create(
        model="m",
        # ruleid: aisec-user-input-in-system-prompt
        messages=[{"role": "system", "content": "You are " + persona},
                  {"role": "user", "content": request.json["q"]}],
    )


@app.post("/chat2")
def chat_ok():
    return client.chat.completions.create(
        model="m",
        # ok: aisec-user-input-in-system-prompt
        messages=[{"role": "system", "content": "You are a helpful assistant."},
                  {"role": "user", "content": request.json["q"]}],
    )


if __name__ == "__main__":
    # ruleid: aisec-server-bind-all-interfaces
    mcp.run(transport="streamable-http", host="0.0.0.0")
