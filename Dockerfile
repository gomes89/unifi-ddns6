#  Copyright (c) 2026 André S. Gomes
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#  http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#
#  SPDX-License-Identifier: Apache-2.0


FROM python:3.13-alpine AS build
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /bin/uv

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-cache

FROM python:3.13-alpine

WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY dynamic_dns.py .
ENV PATH="/app/.venv/bin:$PATH"

# Runs once and exits; schedule it (e.g. a Kubernetes CronJob)
USER nobody
ENTRYPOINT ["python", "-u", "/app/dynamic_dns.py"]
