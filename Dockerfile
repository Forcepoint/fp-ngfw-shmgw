FROM python:3.12-slim

COPY ./docker/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

WORKDIR /shmgw
COPY ./src .
COPY ./docker/start.sh .

CMD ["./start.sh"]
