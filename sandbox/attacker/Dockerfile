FROM python:3.12-slim
RUN mkdir -p /srv/pages /logs
COPY server.py /server.py
EXPOSE 80
CMD ["python3", "-u", "/server.py"]
