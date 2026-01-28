#!/bin/bash

# Use the number of cores * 2 if WORKERS not given
GUNICORN_WORKERS="${WORKERS:-$(($(nproc) * 2))}"

# Start Gunicorn
exec gunicorn --bind api:60000 \
         --workers $GUNICORN_WORKERS --worker-class gevent \
         --worker-connections 1000 \
         shmgw:app
