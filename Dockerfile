FROM ghcr.io/berriai/litellm:1.116.0

WORKDIR /app
COPY src/ /app/src/
COPY config/litellm/config.yaml /app/config.yaml
# Keep callbacks and gateway settings identical when Azure is omitted.
RUN python -c "import yaml; c = yaml.safe_load(open('/app/config.yaml')); c['model_list'] = [m for m in c['model_list'] if m['model_name'] == 'qwen']; yaml.safe_dump(c, open('/app/qwen.yaml', 'w'))"
