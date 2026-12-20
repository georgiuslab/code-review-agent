import torch
from transformers import BitsAndBytesConfig
from smolagents import CodeAgent, TransformersModel
from tools import list_files, read_file, security_scan, find_sensitive_files

# 7B მოდელი 4-bit კვანტიზაციით, რომ Colab-ის T4 GPU-ზე (16GB) ეტეოდეს
model = TransformersModel(
    model_id="Qwen/Qwen2.5-Coder-7B-Instruct",
    device_map="auto",
    max_new_tokens=1024,
    model_kwargs={
        "quantization_config": BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_compute_dtype=torch.float16,
            bnb_4bit_quant_type="nf4",
        )
    },
)

# ინსტრუქციები ინგლისურად ბევრად უკეთესად მუშაობს
INSTRUCTIONS = (
    "You are a code review and security review assistant for a real repository on disk. "
    "Rules:\n"
    "1. Your FIRST step must always be list_files('.') to see the real files.\n"
    "2. Use only file paths that appeared in tool outputs. Never invent, "
    "simulate or guess paths or example projects.\n"
    "3. To learn about the project, read real files such as pom.xml, "
    "build.gradle, package.json or source files with read_file.\n"
    "4. For questions about security, vulnerabilities, safety or risks: call "
    "security_scan('.') and find_sensitive_files(), then read_file on the files "
    "of the top HIGH findings to confirm them (scanner results are only leads, "
    "some may be false positives).\n"
    "5. If a tool returns an ERROR, do not invent content; pick a real path "
    "from the listing instead.\n"
    "6. Answer ONLY from tool outputs. For a security review the final answer "
    "must have: overall risk level, the weaknesses (file:line, why it is "
    "dangerous), and concrete fixes ordered by priority. Then call final_answer."
)

agent = CodeAgent(
    tools=[list_files, read_file, security_scan, find_sensitive_files],
    model=model,
    max_steps=8,
    instructions=INSTRUCTIONS,
)

if __name__ == "__main__":
    while True:
        q = input("> ")
        if q.strip().lower() in {"exit", "quit"}:
            break
        try:
            print(agent.run(q))
        except Exception as e:
            print(f"Agent failed: {e}")
