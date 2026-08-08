FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir flask requests urllib3

COPY fortigate_dashboard.py .

EXPOSE 5000

CMD ["python", "fortigate_dashboard.py"]
