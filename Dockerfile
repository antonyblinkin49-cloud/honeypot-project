FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir maxminddb==2.6.2
# запускаем не от root, а от обычного пользователя
RUN useradd -m -u 1000 honey
COPY honeypot.py geo.py /app/
WORKDIR /data
USER honey
EXPOSE 2323
CMD ["python", "/app/honeypot.py"]
