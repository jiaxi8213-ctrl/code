# WAF API文档

## 核心模块

### 1. 请求解析模块 (parser.py)

#### RequestInfo 类

统一的请求信息对象，包含解析后的所有请求信息。

**属性：**

| 属性 | 类型 | 描述 |
|------|------|------|
| `method` | str | HTTP方法 (GET, POST, etc.) |
| `path` | str | 请求路径（不含查询参数） |
| `full_path` | str | 完整路径（含查询参数） |
| `query_string` | str | 查询参数字符串 |
| `query_params` | Dict[str, Any] | 解析后的查询参数字典 |
| `headers` | Dict[str, str] | HTTP请求头（键为小写） |
| `content_type` | str | Content-Type头 |
| `content_length` | int | 内容长度 |
| `body` | Any | 解析后的请求体 |
| `raw_body` | str | 原始请求体字符串 |
| `cookies` | Dict[str, str] | 解析后的Cookie字典 |
| `client_ip` | str | 客户端IP地址 |
| `is_json` | bool | 是否为JSON请求 |
| `is_form` | bool | 是否为表单请求 |
| `is_xml` | bool | 是否为XML请求 |
| `scheme` | str | URL方案（http/https） |
| `host` | str | 主机名 |
| `user_agent` | str | User-Agent头 |
| `referer` | str | Referer头 |
| `accept` | str | Accept头 |

**方法：**

```python
to_dict() -> Dict[str, Any]
    将RequestInfo转换为字典
```

#### RequestParser 类

请求解析器，用于解析Flask请求对象。

**构造函数：**

```python
RequestParser(max_body_size: int = 1048576)
```

**方法：**

```python
parse(request: Request) -> RequestInfo
    解析Flask请求对象，返回RequestInfo对象
    
    参数:
        request: Flask请求对象
        
    返回:
        包含所有解析结果的RequestInfo对象
```

**使用示例：**

```python
from flask import Flask, request
from src.core.parser import RequestParser

app = Flask(__name__)
parser = RequestParser()

@app.route('/test')
def test():
    request_info = parser.parse(request)
    print(f"Path: {request_info.path}")
    print(f"Client IP: {request_info.client_ip}")
    return 'OK'
```

---

### 2. 请求规范化模块 (normalizer.py)

#### RequestNormalizer 类

请求规范化器，用于规范化HTTP请求数据。

**构造函数：**

```python
RequestNormalizer(strict_mode: bool = False)
```

**方法：**

```python
normalize(request_info: RequestInfo) -> NormalizedRequestInfo
    规范化请求信息
    
    参数:
        request_info: 原始RequestInfo对象
        
    返回:
        规范化后的NormalizedRequestInfo对象
```

#### NormalizedRequestInfo 类

规范化后的请求信息对象。

**新增属性：**

| 属性 | 类型 | 描述 |
|------|------|------|
| `url` | str | 规范化后的完整URL |
| `threats` | List[Dict[str, Any]] | 检测到的威胁列表 |
| `was_normalized` | bool | 是否进行了规范化 |

**方法：**

```python
to_dict() -> Dict[str, Any]
    将对象转换为字典
    
has_threats() -> bool
    检查是否存在威胁
    
get_threat_summary() -> str
    获取威胁摘要字符串
```

**规范化处理：**

- URL解码（处理双重编码）
- Unicode规范化
- 路径遍历防护
- 特殊字符处理
- 空白字符规范化

---

### 3. 拦截器模块 (interceptor.py)

#### RequestInterceptor 类

请求拦截器，提供Flask中间件功能。

**构造函数：**

```python
RequestInterceptor(app: Optional[Flask] = None, enabled: bool = True)
```

**方法：**

```python
init_app(app: Flask) -> None
    初始化Flask应用集成
    
set_rules_engine(rules_engine) -> None
    设置规则引擎
    
exempt(route: str) -> Callable
    装饰器：免除特定路由的拦截
```

**使用示例：**

```python
from flask import Flask
from src.core.interceptor import RequestInterceptor

app = Flask(__name__)
interceptor = RequestInterceptor(app, enabled=True)
```

#### InterceptorMiddleware 类

拦截器中间件，提供中间件模式的请求处理。

---

### 4. 规则管理模块 (rules_manager.py)

#### Rule 类

规则定义对象。

**属性：**

| 属性 | 类型 | 描述 |
|------|------|------|
| `name` | str | 规则名称 |
| `description` | str | 规则描述 |
| `pattern` | str | 匹配模式（正则表达式） |
| `action` | ActionType | 动作类型 |
| `enabled` | bool | 是否启用 |
| `priority` | int | 优先级 |
| `metadata` | Dict[str, Any] | 附加元数据 |

**方法：**

```python
to_dict() -> Dict[str, Any]
    转换为字典
    
from_dict(cls, data: Dict[str, Any]) -> Rule
    从字典创建规则
```

#### ActionType 枚举

```python
ActionType.ALLOW   # 允许请求
ActionType.BLOCK  # 阻止请求
ActionType.LOG    # 记录日志
ActionType.CUSTOM # 自定义处理
```

#### RulesManager 类

规则管理器。

**构造函数：**

```python
RulesManager(storage_type: str = 'memory')
```

**方法：**

```python
add_rule(rule: Rule) -> bool
    添加规则
    
remove_rule(name: str) -> bool
    删除规则
    
get_rule(name: str) -> Optional[Rule]
    获取规则
    
list_rules(enabled_only: bool = False) -> List[Rule]
    列出所有规则
    
enable_rule(name: str, enabled: bool = True) -> bool
    启用/禁用规则
    
load_from_file(filepath: str) -> int
    从JSON文件加载规则
    
save_to_file(filepath: str) -> bool
    保存规则到JSON文件
    
check(request_info: NormalizedRequestInfo) -> CheckResult
    检查请求是否匹配规则
```

**使用示例：**

```python
from src.rules.rules_manager import RulesManager, Rule, ActionType

manager = RulesManager()

# 添加规则
manager.add_rule(Rule(
    name='block-xss',
    description='阻止XSS攻击',
    pattern=r'<script',
    action=ActionType.BLOCK,
    priority=10
))

# 检查请求
result = manager.check(normalized_request)
if result.blocked:
    print(f"请求被阻止: {result.message}")
```

#### CheckResult 类

规则检查结果。

**属性：**

| 属性 | 类型 | 描述 |
|------|------|------|
| `blocked` | bool | 是否被阻止 |
| `rule_name` | str | 匹配的规则名称 |
| `action` | ActionType | 执行的动作 |
| `message` | str | 响应消息 |
| `details` | Dict[str, Any] | 详细信息 |

**方法：**

```python
allowed() -> CheckResult
    创建允许结果
    
blocked(rule_name: str, message: str = '') -> CheckResult
    创建阻止结果
```

---

### 5. 日志模块 (utils/logger.py)

#### WafLogger 类

WAF专用日志器。

**方法：**

```python
get_logger(name: str) -> logging.Logger
    获取日志器
    
log_request(method, path, ip, status_code, duration, blocked)
    记录请求日志
    
log_security_event(event_type: str, details: dict)
    记录安全事件
```

---

## 配置文件 (config.py)

### 主要配置项

```python
# Flask应用配置
FLASK_HOST = '0.0.0.0'           # 监听地址
FLASK_PORT = 5000                # 监听端口
FLASK_DEBUG = False              # 调试模式
FLASK_SECRET_KEY = 'your-key'    # 密钥

# 日志配置
LOG_DIR = '/home/waf-project/logs'
LOG_LEVEL = 'INFO'

# WAF核心配置
MAX_REQUEST_SIZE = 1048576       # 最大请求体大小（字节）
WHITELIST_IPS = []              # IP白名单
BLACKLIST_IPS = []              # IP黑名单

# 响应配置
BLOCK_STATUS_CODE = 403          # 阻止响应状态码
BLOCK_MESSAGE = 'Forbidden'      # 阻止响应消息

# 安全配置
ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']

# 代理配置
TRUST_PROXY = True               # 是否信任代理
TRUST_PROXY_COUNT = 1           # 可信代理数量
```

---

## 响应格式

### 成功响应

```json
{
    "status": "healthy",
    "message": "OK"
}
```

### 错误响应

```json
{
    "error": "Forbidden",
    "message": "Request blocked by WAF",
    "rule": "block-xss"
}
```

### 测试端点响应

```json
{
    "message": "Test endpoint response",
    "method": "GET",
    "path": "/test",
    "query": {},
    "client_ip": "127.0.0.1"
}
```
