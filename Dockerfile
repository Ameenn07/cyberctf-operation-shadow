FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . .

# Recompile C binaries for Linux x86_64 (replaces any macOS arm64 binaries)
RUN cd c_programs && \
    gcc -m64 -fno-stack-protector -w -no-pie -z execstack \
        -o format_string format_string.c && \
    gcc -m64 -fno-stack-protector -w -no-pie -z execstack \
        -o buffer_overflow buffer_overflow.c -Wno-deprecated-declarations

RUN pip install --no-cache-dir -r requirements.txt

EXPOSE 8080

CMD ["python", "app.py"]
