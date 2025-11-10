# Use a recent Ubuntu image as the base
FROM ubuntu:latest

# Avoid interactive prompts during installation
ENV DEBIAN_FRONTEND=noninteractive

# Update the package list and install project dependencies
# iproute2 provides the 'tc' command
# procps provides 'sysctl'
RUN apt-get update && apt-get install -y \
    iproute2 \
    procps \
    iperf3 \
    tcpdump \
    kmod \
    iputils-ping \
    python3 \
    python3-scapy \
    python3-pandas \
    python3-matplotlib \
    python3-seaborn \
    && rm -rf /var/lib/apt/lists/*

# Set the working directory inside the container
WORKDIR /project

# Copy the rest of the project files into the container
# The python dependencies are now installed via apt, so we just copy the project files.
COPY . .

# The default command to run when the container starts, dropping you into a shell
CMD ["/bin/bash"]
