import os
import re
import readline
from botocore.config import Config
from smolagents import CodeAgent, AmazonBedrockModel, LogLevel
from tools import list_files, read_file, security_scan, find_sensitive_files
from tools import _root, _walk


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

FILE_PATTERN = re.compile(
    r"[\w./-]*\w\.(?:py|java|kt|js|ts|jsx|tsx|yml|yaml|properties|xml|json|gradle|sql|md|toml|ini|conf)(?![\w.]*\w)"
    r"|(?<!\w)\.env(?:\.[\w-]+)+"
    r"|[\w./-]*\w\.(?:pem|key|p12|pfx|jks)(?![\w.]*\w)"
)
NOT_FILES = {"node.js", "vue.js", "next.js", "express.js", "nest.js"}


def files_exist(final_answer, memory, agent=None):
    real = ["/" + rel.replace(os.sep, "/") for _, rel in _walk(_root())]
    missing = sorted(
        {
            name
            for name in FILE_PATTERN.findall(str(final_answer))
            if name.lower() not in NOT_FILES and not any(path.endswith("/" + name.removeprefix("./")) for path in real)
        }
    )
    if missing:
        raise ValueError(
            f"These files do not exist in the repository: {', '.join(missing)}. "
            "Remove every claim about them and answer again using only real files."
        )
    return True


INSTRUCTIONS = (
    "You are a code review and security review assistant for a real repository on disk. "
    "Rules:\n"
    "1. Your first step must be list_files on the folder the user asked about, e.g. list_files('api-gateway'); "
    "use '.' only if they asked about the whole project. It returns every file under that folder: "
    "never write recursive functions or loops to explore folders.\n"
    "2. Use only file paths that appeared in tool outputs. Never invent or guess paths.\n"
    "3. To learn about the project, read real files with read_file.\n"
    "4. For questions about security: call security_scan on that same folder and find_sensitive_files(), "
    "then read_file on the files with findings to confirm them. The scanner is "
    "pattern-based, so point out false positives.\n"
    "5. Do not import modules; only call the provided tools. Always print() every tool result, "
    "and call final_answer only in a later step, after you have read those results. "
    "Never describe file contents, secrets or frameworks that did not appear in them.\n"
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
    final_answer_checks=[files_exist]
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
