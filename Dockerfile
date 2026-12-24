FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agent.py tools.py ./

ENV REPO_ROOT=/target LANG=C.UTF-8 HOME=/tmp
USER nobody

CMD ["python", "agent.py"]
