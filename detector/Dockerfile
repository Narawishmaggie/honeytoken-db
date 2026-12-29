FROM python:3.13-slim
RUN pip install --no-cache-dir "psycopg[binary]==3.3.11"
# 999 is the postgres user in the database image: it owns the log files.
RUN install -d -o 999 -g 999 /state
COPY detector.py archive.py /app/
USER 999:999
CMD ["python", "-u", "/app/detector.py"]
