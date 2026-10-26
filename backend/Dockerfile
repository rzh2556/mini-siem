FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai

WORKDIR /app

# pip 源可通过 --build-arg 覆盖，默认官方 PyPI（不再硬编码清华镜像）：
#   docker compose build --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
#   # 或在 .env 里设置 PIP_INDEX_URL，由 docker-compose.yml 的 build.args 透传
ARG PIP_INDEX_URL=https://pypi.org/simple

# 说明：这里不再通过 apt 安装 curl/tzdata，让镜像构建只依赖 pip 源，
# 避免国内服务器因 deb.debian.org 无法解析（DNS 不通）导致构建直接失败。
# 容器内的时区由 requirements.txt 中的 tzdata 包（Python zoneinfo）提供，
# 健康检查改用 Python 发起请求，因此不再需要 curl。
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check \
        --index-url "${PIP_INDEX_URL}" -r requirements.txt

COPY app ./app
COPY rules ./rules

EXPOSE 8000

# 健康检查：请求 /api/v1/health，返回 200 视为健康（docker-compose 的
# frontend.depends_on.condition=service_healthy 依赖此检查，端口/路径需与
# uvicorn 的监听端口和 API_PREFIX 保持一致）
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
    CMD python -c "import sys,urllib.request;sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health',timeout=3).getcode()==200 else 1)"

# 说明（保留 root 的取舍）：容器需要写 /app/data（SQLite）与 /app/rules（规则热加载），
# 这两处是宿主机 bind mount，属主由宿主机决定；改成非 root 极易出现「无法建库/规则不可写」。
# 权限收敛交给 compose 侧的 cap_drop: [ALL] + cap_add: [NET_ADMIN] + no-new-privileges。
# 如需非 root：在 compose 里加 user: "1000:1000"，并先 chown -R 1000:1000 data backend/rules geoip。
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
