FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
WORKDIR /srv/waf
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home waf
COPY --chown=waf:waf app ./app
COPY --chown=waf:waf models ./models
RUN mkdir -p data && chown waf:waf data
USER waf
EXPOSE 8080 9000
CMD ["python", "-m", "app.main"]
