# soc-python

SOC 学习项目：用 Python 分析 Web 访问日志，快速找出高频 IP、异常 URL、HTTP 状态码和请求方法。

## 项目结构

```text
soc-python/
├── log_analyzer.py
├── sample_access.log
├── test_log_analyzer.py
└── README.md
```

## 快速开始

```bash
python log_analyzer.py sample_access.log --top 10
```

生成 Markdown 报告：

```bash
python log_analyzer.py sample_access.log --top 10 --report report.md
```

## 运行测试

```bash
python -m unittest discover -s . -p "test_*.py" -v
```

## 适用场景

- 分析 Nginx/Apache 访问日志。
- 快速定位高频来源 IP 和异常 URL。
- 为应急响应、暴力破解研判和 Web 异常流量排查提供初步统计结果。
