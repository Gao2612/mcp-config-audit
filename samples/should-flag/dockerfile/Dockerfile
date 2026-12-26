FROM python:3.13-slim
RUN pip install acme-mcp==1.0.0
ENV MCP_HOST=0.0.0.0 \
    MCP_TRANSPORT=streamable-http
CMD ["acme-mcp"]
