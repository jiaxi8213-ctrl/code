# Python轻量级WAF（Web应用防火墙）

## 项目简介

一个基于Flask的轻量级Web应用防火墙实现，提供请求解析、请求规范化和请求拦截等核心功能。

## 项目结构

```
/home/waf-project/
├── venv/                   # Python虚拟环境
├── requirements.txt        # 依赖清单
├── config.py              # 全局配置
├── app.py                 # Flask主应用
├── src/                   # 源代码目录
│   ├── __init__.py
│   ├── core/
│   │   └── __init__.py
│   ├── rules/
│   │   └── __init__.py
│   └── utils/
│       └── __init__.py
├── tests/                 # 测试目录
│   └── __init__.py
├── docs/                  # 文档目录
├── logs/                  # 日志目录
└── README.md             # 项目说明
```

## 快速开始

### 环境要求

- Python 3.8+
- CentOS 7/8
- pip包管理器

### 安装步骤

1. **创建虚拟环境**
   ```bash
   python3 -m venv venv
   ```

2. **激活虚拟环境**
   ```bash
   source venv/bin/activate
   ```

3. **安装依赖**
   ```bash
   pip install -r requirements.txt
   ```

4. **启动应用**
   ```bash
   python app.py
   ```

### CentOS依赖安装（如果需要）

```bash
# 安装Python3和pip
sudo yum install python3 python3-pip python3-devel

# 如果遇到编译问题，可能需要安装开发工具
sudo yum groupinstall "Development Tools"
```

## 测试应用

使用curl或浏览器访问:

```bash
# 健康检查
curl http://localhost:5000/health

# 测试路由（POST请求）
curl -X POST http://localhost:5000/test \
  -H "Content-Type: application/json" \
  -d '{"test": "data"}'

# 主页
curl http://localhost:5000/
```

预期响应:
- `/health` 返回: `{"status": "ok"}`
- `/test` 返回: `{"message": "测试路由响应", "received": {...}}`

## 配置说明

主要配置项在 `config.py` 文件中:

| 配置项 | 说明 | 默认值 |
|--------|------|--------|
| DEBUG | 调试模式开关 | True |
| HOST | 监听地址 | 0.0.0.0 |
| PORT | 监听端口 | 5000 |
| LOG_LEVEL | 日志级别 | INFO |
| MAX_CONTENT_LENGTH | 请求体最大大小 | 16MB |

## 下一步计划

完成这个基础框架后，下一阶段会添加:
- `src/core/parser.py` - 请求解析模块
- `src/core/normalizer.py` - 请求规范化模块
- `src/core/interceptor.py` - 请求拦截模块

## License

MIT
