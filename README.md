# WAF - Web Application Firewall

基于Python的Web应用防火墙，提供HTTP请求拦截、解析和规范化功能。

## 架构概览

```
┌─────────────────────────────────────────────────────────────┐
│                      WAF 架构                               │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────────┐  │
│  │  Client  │───▶│  Interceptor │───▶│  Rules Engine   │  │
│  └──────────┘    └──────────────┘    └──────────────────┘  │
│                        │                     │               │
│                        ▼                     ▼               │
│                 ┌──────────────┐    ┌──────────────────┐   │
│                 │   Parser     │    │  Allow/Block/Log │   │
│                 └──────────────┘    └──────────────────┘   │
│                        │                                    │
│                        ▼                                    │
│                 ┌──────────────┐                            │
│                 │  Normalizer  │                            │
│                 └──────────────┘                            │
│                        │                                    │
│                        ▼                                    │
│                 ┌──────────────┐                            │
│                 │   Backend    │◀─────────────────────────  │
│                 │  (Flask)     │                            │
│                 └──────────────┘                            │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

## 功能特性

- **请求拦截**: 使用Flask中间件拦截所有HTTP请求
- **请求解析**: 支持URL、Headers、Body、Cookie的完整解析
- **请求规范化**: 处理URL编码、大小写、空白字符等
- **规则引擎**: 支持自定义规则和动作（allow/block/log）
- **威胁检测**: 内置XSS、SQL注入、路径遍历等检测
- **完整日志**: 请求日志、安全事件日志分离记录

## CentOS环境配置

### 系统依赖安装

```bash
# 系统包管理器更新
yum update -y

# 安装开发工具
yum groupinstall "Development Tools" -y

# 安装Python 3.8+及相关依赖
yum install -y python3 python3-pip python3-devel
yum install -y openssl-devel libffi-devel

# 验证Python版本
python3 --version
pip3 --version
```

### 项目设置

```bash
# 进入项目目录
cd /home/waf-project

# 创建虚拟环境
python3 -m venv venv

# 激活虚拟环境
source venv/bin/activate

# 升级pip
pip install --upgrade pip setuptools wheel

# 安装依赖
pip install -r requirements.txt
```

## 快速启动

### 开发模式

```bash
# 激活虚拟环境
source venv/bin/activate

# 启动应用
python app.py
```

应用将在 `http://0.0.0.0:5000` 启动

### 生产模式（使用Gunicorn）

```bash
# 激活虚拟环境
source venv/bin/activate

# 使用Gunicorn启动
gunicorn -w 2 -b 0.0.0.0:5000 app:app
```

## API文档

### 基础端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/` | GET | 首页/健康检查 |
| `/health` | GET | 健康检查 |
| `/info` | GET | 获取WAF信息 |
| `/test` | GET/POST/PUT/DELETE | 测试端点 |

### 测试端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/test/json` | POST | 测试JSON请求解析 |
| `/test/form` | POST | 测试表单请求解析 |
| `/debug/request` | GET/POST | 显示请求调试信息 |

### 规则管理

| 端点 | 方法 | 描述 |
|------|------|------|
| `/rules` | GET | 列出所有规则 |
| `/rules/<name>/enable` | POST | 启用规则 |
| `/rules/<name>/disable` | POST | 禁用规则 |

## 配置说明

所有配置在 `config.py` 文件中：

```python
# Flask应用配置
FLASK_HOST = '0.0.0.0'
FLASK_PORT = 5000
FLASK_DEBUG = False

# 日志配置
LOG_DIR = '/home/waf-project/logs'
LOG_LEVEL = 'INFO'

# WAF核心配置
MAX_REQUEST_SIZE = 1048576  # 1MB
BLOCK_STATUS_CODE = 403
```

## 目录结构

```
/home/waf-project/
├── venv/                        # Python虚拟环境
├── requirements.txt             # 依赖清单
├── config.py                    # 全局配置文件
├── app.py                       # Flask应用主入口
├── src/
│   ├── __init__.py
│   ├── core/
│   │   ├── __init__.py
│   │   ├── interceptor.py      # 请求拦截器
│   │   ├── parser.py           # 请求解析模块
│   │   └── normalizer.py       # 请求规范化
│   ├── rules/
│   │   ├── __init__.py
│   │   └── rules_manager.py    # 规则管理
│   └── utils/
│       ├── __init__.py
│       └── logger.py           # 日志工具
├── tests/
│   ├── __init__.py
│   └── test_basic.py           # 基础测试
├── docs/
│   └── API文档.md              # API文档
├── logs/                        # 日志目录
└── README.md                    # 本文件
```

## 测试

```bash
# 运行所有测试
pytest tests/ -v

# 运行特定测试文件
pytest tests/test_basic.py -v

# 运行特定测试类
pytest tests/test_basic.py::TestRequestParser -v
```

## 故障排除

### 端口被占用

```bash
# 查看占用端口的进程
lsof -i :5000

# 或
netstat -tulpn | grep 5000

# 终止进程
kill <PID>
```

### 虚拟环境问题

```bash
# 重新创建虚拟环境
rm -rf venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 权限问题

```bash
# 确保日志目录有写入权限
chmod 755 /home/waf-project/logs
```

### SELinux问题

如果启用了SELinux，可能需要：

```bash
# 允许httpd访问网络
setsebool -P httpd_can_network_connect 1

# 允许httpd读取应用文件
setsebool -P httpd_read_user_content 1
```

## 许可证

MIT License
