FROM python:3.13-slim
# 999 is the postgres user in the database image: it owns the log files.
RUN install -d -o 999 -g 999 /state
COPY detector.py /app/detector.py
USER 999:999
CMD ["python", "-u", "/app/detector.py"]
