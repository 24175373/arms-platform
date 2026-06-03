FROM python:3.11-slim

WORKDIR /app

RUN pip install flask mysql-connector-python

COPY app.py .

RUN mkdir -p /var/log/webapp

EXPOSE 5000

CMD ["python", "app.py"]
