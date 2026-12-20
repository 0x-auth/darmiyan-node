FROM python:3.12-slim
LABEL org.opencontainers.image.title="Darmiyan node"
LABEL org.opencontainers.image.description="A pair-based co-witness chain node (DOI 10.5281/zenodo.25440534)"
WORKDIR /app
RUN pip install --no-cache-dir cryptography==43.0.1
COPY core.py node.py fraud.py /app/
EXPOSE 7777
CMD ["python3", "-u", "node.py"]
