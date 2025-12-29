# LightWAF - 轻量级Web应用防火墙

![LightWAF](https://img.shields.io/badge/LightWAF-v1.0.0-blue)
![Python](https://img.shields.io/badge/Python-3.8+-green)
![Flask](https://img.shields.io/badge/Flask-2.3.0-orange)

## 项目概述

LightWAF是一个轻量级的Python Web应用防火墙（WAF）项目，提供HTTP请求拦截、解析、规范化以及基础的安全防护功能。

### 核心特性

- 🚀 **轻量级设计** - 简洁的架构，易于理解和扩展
- 🔍 **请求解析** - 支持URL、Headers、Body、Cookie的全面解析
- 🔧 **请求规范化** - URL解码、大小写规范化、特殊字符处理
- 🛡️ **威胁检测** - 内置SQL注入、XSS、路径遍历检测
- 📊 **规则引擎** - 灵活的规则配置，支持allow/block/log动作
- 📝 **完整日志** - 详细的请求日志记录

## 架构图

```
                    ┌─────────────────┐
                    │   HTTP Request  │
                    └────────┬────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │   WAF Middleware │
                    │  (拦截器核心)    │
                    └────────┬────────┘
                             │
              ┌──────────────┼──────────────┐
              ▼              ▼              ▼
       ┌──────────┐  ┌──────────┐  ┌──────────┐
       │ Request  │  │ Request  │  │  Rules   │
       │  Parser  │  │Normalizer│  │  Manager │
       └──────────┘  └──────────┘  └──────────┘
              │              │              │
              └──────────────┼──────────────┘
                             ▼
                    ┌─────────────────┐
                    │  Flask Routes   │
                    └────────┬────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │  HTTP Response  │
                    └─────────────────┘
```

## 环境配置

### 前置要求

- Python 3.8+
- pip 或 conda

### 安装步骤

#### 1. 克隆项目

```bash
cd /home/engine/project
```

#### 2. 创建虚拟环境

**使用 venv:**
```bash
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# 或
venv\Scripts\activate  # Windows
```

**使用 conda:**
```bash
conda create -n waf-project python=3.10
conda activate waf-project
```

#### 3. 安装依赖

```bash
pip install -r requirements.txt
```

#### 4. 配置环境变量（可选）

创建 `.env` 文件：

```bash
SECRET_KEY=your-secret-key-here
DEBUG=false
HOST=0.0.0.0
PORT=5000
LOG_LEVEL=INFO
```

## 快速启动

### 方式一：直接运行

```bash
python app.py
```

### 方式二：使用Flask命令

```bash
export FLASK_APP=app.py
export FLASK_ENV=development
flask run --host=0.0.0.0 --port=5000
```

### 验证安装

启动应用后，访问以下端点验证：

```bash
# 健康检查
curl http://localhost:5000/health

# Ping测试
curl http://localhost:5000/ping

# API信息
curl http://localhost:5000/api
```

## 项目结构

```
waf-project/
├── venv/                          # 虚拟环境
├── requirements.txt               # 依赖清单
├── config.py                      # 全局配置文件
├── app.py                         # Flask应用主入口
├── .env                           # 环境变量（可选）
├── src/
│   ├── __init__.py
│   ├── core/                      # 核心模块
│   │   ├── __init__.py
│   │   ├── interceptor.py         # 请求拦截器
│   │   ├── parser.py              # 请求解析模块
│   │   └── normalizer.py          # 请求规范化
│   ├── rules/                     # 规则模块
│   │   ├── __init__.py
│   │   └── rules_manager.py       # 规则管理
│   └── utils/                     # 工具模块
│       ├── __init__.py
│       └── logger.py              # 日志工具
├── tests/                         # 测试文件
│   ├── __init__.py
│   └── test_basic.py              # 基础测试
├── docs/                          # 文档
│   └── API文档.md
├── logs/                          # 日志目录（自动生成）
└── README.md                      # 项目说明
```

## API文档

### 基础端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/health` | GET | 健康检查 |
| `/ping` | GET | 存活检查 |
| `/` | GET | 服务信息 |
| `/api` | GET | API信息 |
| `/api/test` | GET/POST/PUT/DELETE | 测试端点 |

### 规则管理端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/rules` | GET | 获取所有规则 |
| `/api/rules/<name>/enable` | POST | 启用规则 |
| `/api/rules/<name>/disable` | POST | 禁用规则 |

### 请求信息端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/request/info` | GET/POST | 获取请求详细信息 |

## 配置说明

### config.py 配置项

```python
class Config:
    # 应用配置
    APP_NAME = "LightWAF"
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
    DEBUG = True
    
    # 服务配置
    HOST = "0.0.0.0"
    PORT = 5000
    
    # 日志配置
    LOG_LEVEL = "INFO"
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    # WAF配置
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB
    TRUSTED_PROXIES = ["127.0.0.1", "10.0.0.0/8", ...]
    
    # 规则配置
    DEFAULT_ACTION = "allow"
    BLOCK_STATUS_CODE = 403
    BLOCK_RESPONSE_MESSAGE = "Access Denied by LightWAF"
```

### 规则格式

```json
{
    "name": "block_sql_injection",
    "description": "阻止SQL注入尝试",
    "action": "block",
    "priority": 20,
    "conditions": [
        {
            "type": "query",
            "operator": "contains",
            "value": "UNION SELECT"
        }
    ],
    "enabled": true
}
```

## 测试

### 运行所有测试

```bash
pytest tests/ -v
```

### 运行覆盖率测试

```bash
pytest tests/ --cov=src --cov-report=html
```

### 测试内容

测试用例包括：
- ✅ 请求解析正确性
- ✅ 规范化功能验证
- ✅ 中间件流程验证
- ✅ 规则匹配功能
- ✅ Flask应用集成

## 开发

### 添加新功能

1. 在 `src/core/` 添加新的处理器
2. 在 `src/rules/` 添加新的规则类型
3. 在 `src/utils/` 添加新的工具函数
4. 添加相应的测试用例

### 代码风格

遵循PEP 8规范，使用black格式化：

```bash
black src/ tests/
```

## 日志

日志文件保存在 `logs/` 目录下，按日期生成：

```
logs/waf_20231201.log
logs/waf_20231202.log
```

## 安全考虑

⚠️ **注意**: 这是一个基础WAF实现，用于学习和演示目的。在生产环境中，请考虑：

- 使用专业的WAF产品（如ModSecurity）
- 定期更新规则库
- 实施多层安全策略
- 进行安全审计

## 许可证

MIT License

## 贡献

欢迎提交Issue和Pull Request！
