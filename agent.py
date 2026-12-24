import os
import readline
from botocore.config import Config
from smolagents import CodeAgent, AmazonBedrockModel
from tools import list_files, read_file, security_scan, find_sensitive_files


class BedrockModel(AmazonBedrockModel):
    def create_client(self):
        client = super().create_client()
        client.meta.events.register(
            "after-call.bedrock-runtime.Converse",
            lambda parsed, **kwargs: parsed.get("output", {}).get("message", {}).setdefault("tool_calls", None),
        )
        return client


model = BedrockModel(
    model_id="deepseek.v3.2",
    client_kwargs={
        "region_name": os.environ.get("AWS_REGION", "us-east-1"),
        "config": Config(read_timeout=600),
    },
)

INSTRUCTIONS = (
    "You are a code review and security review assistant for a real repository on disk. "
    "Rules:\n"
    "1. Your first step must be list_files('.') to see the real files.\n"
    "2. Use only file paths that appeared in tool outputs. Never invent or guess paths.\n"
    "3. To learn about the project, read real files with read_file.\n"
    "4. For questions about security: call security_scan('.') and find_sensitive_files(), "
    "then read_file on the files with findings to confirm them. The scanner is "
    "pattern-based, so point out false positives.\n"
    "5. Do not import modules; only call the provided tools.\n"
    "6. If a tool returns an ERROR, do not invent content.\n"
    "7. Answer only from tool outputs, in the same language as the user's question. "
    "For a security review include: overall risk level, weaknesses (file:line and why "
    "they are dangerous), and fixes ordered by priority. Deliver it with final_answer."
)

agent = CodeAgent(
    tools=[list_files, read_file, security_scan, find_sensitive_files],
    model=model,
    max_steps=8,
    instructions=INSTRUCTIONS,
)

if __name__ == "__main__":
    while True:
        q = input("> ").encode("utf-8", "surrogateescape").decode("utf-8", "ignore")
        if q.strip().lower() in {"exit", "quit"}:
            break
        try:
            print(agent.run(q))
        except Exception as e:
            print(f"Agent failed: {e}")
