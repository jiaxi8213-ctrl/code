# LightWAF API文档

## 概述

本文档描述LightWAF项目的核心模块API，包括请求解析、规范化、拦截器和规则管理模块。

---

## 模块索引

- [核心模块](#核心模块)
  - [RequestParser](#requestparser)
  - [RequestInfo](#requestinfo)
  - [RequestNormalizer](#requestnormalizer)
  - [WAFInterceptor](#wafinterceptor)
- [规则模块](#规则模块)
  - [Rule](#rule)
  - [RulesManager](#rulesmanager)
- [工具模块](#工具模块)
  - [WAFLogger](#waflogger)

---

## 核心模块

### RequestParser

HTTP请求解析器类，提供完整的请求解析功能。

#### 类签名

```python
class RequestParser:
    CONTENT_TYPE_PARSERS: Dict[str, str]
    
    def __init__(self, request):
        """初始化解析器"""
    
    def parse(self) -> RequestInfo:
        """执行完整的请求解析"""
```

#### 方法

##### `__init__(self, request)`

初始化解析器。

**参数:**
- `request` (flask.Request): Flask请求对象

##### `parse(self) -> RequestInfo`

执行完整的请求解析，解析所有请求组件。

**返回:**
- `RequestInfo`: 包含所有解析结果的统一对象

**解析内容:**
- HTTP方法 (method)
- URL路径 (path)
- 查询参数 (query_params)
- HTTP头 (headers)
- Cookies (cookies)
- 请求体 (body)
- 客户端IP (client_ip)

##### `_parse_query_params(self) -> Dict[str, Any]`

解析查询参数。

**返回:**
- `Dict[str, Any]`: 解析后的查询参数（自动类型转换）

##### `_parse_headers(self) -> Dict[str, str]`

解析HTTP请求头。

**返回:**
- `Dict[str, str]`: 请求头字典（键为小写）

##### `_parse_cookies(self) -> Dict[str, str]`

解析Cookie。

**返回:**
- `Dict[str, str]`: Cookie字典

##### `_get_client_ip(self) -> str`

识别真实客户端IP。

**支持:**
- X-Forwarded-For
- X-Real-IP
- CF-Connecting-IP
- True-Client-IP

**返回:**
- `str`: 客户端IP地址

##### `_parse_body(self, content_type: str, body: bytes) -> Any`

根据Content-Type解析请求体。

**参数:**
- `content_type` (str): Content-Type头
- `body` (bytes): 原始请求体字节

**支持格式:**
- application/json
- application/xml
- application/x-www-form-urlencoded
- multipart/form-data
- text/plain
- text/html

---

### RequestInfo

统一的请求信息数据类。

#### 类签名

```python
@dataclass
class RequestInfo:
    method: str = "UNKNOWN"
    url: str = ""
    path: str = ""
    query_string: str = ""
    query_params: Dict[str, Any] = field(default_factory=dict)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None
    body_raw: Optional[bytes] = None
    content_type: str = ""
    content_length: int = 0
    client_ip: str = ""
    remote_addr: str = ""
    timestamp: str = ""
    normalized: bool = False
    normalization_notes: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
```

---

### RequestNormalizer

HTTP请求规范化器。

#### 类签名

```python
class RequestNormalizer:
    CONTROL_CHARS: re.Pattern
    SQLI_PATTERN: re.Pattern
    XSS_PATTERN: re.Pattern
    
    def __init__(self):
        """初始化规范化器"""
    
    def normalize(self, request_info) -> Tuple[Dict[str, Any], List[str]]:
        """规范化请求信息"""
    
    def normalize_string(self, text: str, remove_control: bool = True) -> str:
        """规范化单个字符串"""
    
    def detect_threats(self, request_info) -> Dict[str, List[str]]:
        """检测潜在威胁"""
```

#### 方法

##### `normalize(self, request_info) -> Tuple[Dict[str, Any], List[str]]`

规范化请求信息。

**参数:**
- `request_info` (RequestInfo|dict): 请求信息对象或字典

**处理内容:**
- URL双重编码解码
- Unicode转义处理
- 路径标准化（移除./ ../）
- 大小写规范化
- 空白字符规范化
- 特殊字符移除

**返回:**
- `Tuple[Dict[str, Any], List[str]]`: (规范化后的数据, 规范化说明列表)

##### `normalize_string(self, text: str, remove_control: bool = True) -> str`

规范化单个字符串。

**参数:**
- `text` (str): 原始字符串
- `remove_control` (bool): 是否移除控制字符

**返回:**
- `str`: 规范化后的字符串

##### `detect_threats(self, request_info) -> Dict[str, List[str]]`

检测潜在威胁。

**检测类型:**
- `sql_injection`: SQL注入特征
- `xss`: XSS攻击特征
- `path_traversal`: 路径遍历

**返回:**
- `Dict[str, List[str]]`: 检测到的威胁列表

**示例:**
```python
threats = normalizer.detect_threats(request_info)
# {
#     "sql_injection": ["参数'search'中检测到SQL注入"],
#     "xss": [],
#     "path_traversal": [],
#     "other": []
# }
```

---

### WAFInterceptor

WAF请求拦截器，提供Flask中间件和请求拦截功能。

#### 类签名

```python
class WAFInterceptor:
    def __init__(self, app: Flask = None):
        """初始化拦截器"""
    
    def init_app(self, app: Flask):
        """初始化Flask应用"""
    
    def before_request(self, func: Callable) -> Callable:
        """添加before_request处理器"""
    
    def after_request(self, func: Callable) -> Callable:
        """添加after_request处理器"""
```

#### 方法

##### `__init__(self, app: Flask = None)`

初始化拦截器。

**参数:**
- `app` (Flask): Flask应用实例（可选）

##### `init_app(self, app: Flask)`

初始化Flask应用，注册中间件。

**自动注册:**
- `before_request` 处理器
- `after_request` 处理器
- 403错误处理器
- 400错误处理器
- 异常处理器

##### `before_request(self, func: Callable) -> Callable`

添加before_request处理器装饰器。

**处理器签名:**
```python
def handler(request_info: RequestInfo, normalized_data: Dict) -> Optional[Response]:
    ...
```

**返回:**
- 如果返回Response，请求将被拦截
- 返回None继续处理

##### `after_request(self, func: Callable) -> Callable`

添加after_request处理器装饰器。

**处理器签名:**
```python
def handler(request_info: RequestInfo, normalized_data: Dict, response: Response) -> Response:
    ...
```

---

### 便捷函数

#### `parse_request(request) -> RequestInfo`

便捷的请求解析函数。

**参数:**
- `request` (flask.Request): Flask请求对象

**返回:**
- `RequestInfo`: 解析后的请求信息

**示例:**
```python
from src.core import parse_request

@app.route('/api/endpoint')
def handle_request():
    request_info = parse_request(request)
    return jsonify({
        'ip': request_info.client_ip,
        'path': request_info.path
    })
```

#### `normalize_request(request_info) -> Tuple[Dict[str, Any], List[str]]`

便捷的请求规范化函数。

**参数:**
- `request_info` (RequestInfo): 请求信息对象

**返回:**
- `Tuple[Dict[str, Any], List[str]]`: (规范化后的数据, 规范化说明列表)

---

## 规则模块

### Rule

WAF规则类。

#### 类签名

```python
class Rule:
    def __init__(self, rule_data: Dict[str, Any]):
        """初始化规则"""
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
    
    def matches(self, request_info: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """检查请求是否匹配此规则"""
```

#### 属性

| 属性 | 类型 | 描述 |
|------|------|------|
| `name` | str | 规则名称 |
| `description` | str | 规则描述 |
| `action` | str | 动作类型 (allow/block/log) |
| `priority` | int | 优先级（数字越小优先级越高） |
| `conditions` | List[Dict] | 条件列表 |
| `enabled` | bool | 是否启用 |

#### 条件格式

```python
{
    "type": "path|header|query|ip|method|user_agent",
    "operator": "eq|neq|contains|startswith|endswith|regex|match",
    "value": "匹配值"
}
```

**操作符说明:**
- `eq`: 精确匹配
- `neq`: 不等于
- `contains`: 包含
- `startswith`: 前缀匹配
- `endswith`: 后缀匹配
- `regex`: 正则表达式匹配
- `match`: 完整正则匹配

#### 方法

##### `matches(self, request_info: Dict[str, Any]) -> Tuple[bool, Optional[str]]`

检查请求是否匹配此规则。

**参数:**
- `request_info` (Dict): 请求信息字典

**返回:**
- `Tuple[bool, Optional[str]]`: (是否匹配, 匹配的条件类型)

---

### RulesManager

规则管理器。

#### 类签名

```python
class RulesManager:
    def __init__(self, storage: str = "memory"):
        """初始化规则管理器"""
    
    def add_rule(self, rule: Rule) -> bool:
        """添加规则"""
    
    def remove_rule(self, rule_name: str) -> bool:
        """移除规则"""
    
    def get_rule(self, rule_name: str) -> Optional[Rule]:
        """获取规则"""
    
    def get_all_rules(self) -> List[Rule]:
        """获取所有规则"""
    
    def check_request(self, request_info: Dict[str, Any]) -> Tuple[str, Optional[Rule], Dict]:
        """检查请求匹配哪个规则"""
    
    def enable_rule(self, rule_name: str) -> bool:
        """启用规则"""
    
    def disable_rule(self, rule_name: str) -> bool:
        """禁用规则"""
```

#### 方法

##### `add_rule(self, rule: Rule) -> bool`

添加规则。

**参数:**
- `rule` (Rule): Rule对象

**返回:**
- `bool`: 是否添加成功

##### `remove_rule(self, rule_name: str) -> bool`

移除规则。

**参数:**
- `rule_name` (str): 规则名称

**返回:**
- `bool`: 是否移除成功

##### `get_all_rules(self) -> List[Rule]`

获取所有规则（按优先级排序）。

**返回:**
- `List[Rule]`: 规则列表

##### `check_request(self, request_info: Dict[str, Any]) -> Tuple[str, Optional[Rule], Dict]`

检查请求匹配哪个规则。

**参数:**
- `request_info` (Dict): 请求信息

**返回:**
- `Tuple[str, Optional[Rule], Dict]`: (动作, 匹配的规则, 所有匹配的规则详情)

**动作优先级:** block > allow > log

##### `enable_rule(self, rule_name: str) -> bool`

启用规则。

**返回:**
- `bool`: 是否成功

##### `disable_rule(self, rule_name: str) -> bool`

禁用规则。

**返回:**
- `bool`: 是否成功

---

## 工具模块

### WAFLogger

WAF专用日志器。

#### 类签名

```python
class WAFLogger:
    _instance: Optional['WAFLogger'] = None
    _initialized: bool = False
    
    def __new__(cls):
        """单例模式"""
    
    def debug(self, message: str, **kwargs):
        """记录调试日志"""
    
    def info(self, message: str, **kwargs):
        """记录信息日志"""
    
    def warning(self, message: str, **kwargs):
        """记录警告日志"""
    
    def error(self, message: str, **kwargs):
        """记录错误日志"""
    
    def critical(self, message: str, **kwargs):
        """记录严重错误日志"""
    
    def exception(self, message: str, **kwargs):
        """记录异常日志"""
    
    def log_request(self, request_info: dict, action: str, blocked: bool = False):
        """记录请求日志"""
```

#### 方法

##### `log_request(self, request_info: dict, action: str, blocked: bool = False)`

记录请求日志。

**参数:**
- `request_info` (dict): 请求信息字典
- `action` (str): 采取的动作
- `blocked` (bool): 是否被阻止

---

## 全局配置

### Config类

```python
class Config:
    # 应用配置
    APP_NAME = "LightWAF"
    APP_VERSION = "1.0.0"
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
    DEBUG = True
    HOST = "0.0.0.0"
    PORT = 5000
    
    # 日志配置
    LOG_LEVEL = "INFO"
    LOG_FORMAT = "..."
    
    # WAF配置
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
    TRUSTED_PROXIES = [...]
    PROXY_HEADERS = [...]
    
    # 规则配置
    RULES_STORAGE = "memory"
    DEFAULT_ACTION = "allow"
    BLOCK_STATUS_CODE = 403
```

---

## 使用示例

### 基础使用

```python
from flask import Flask, request, jsonify
from src.core import WAFInterceptor, parse_request
from src.rules import rules_manager

app = Flask(__name__)
interceptor = WAFInterceptor(app)

@app.route('/api/data', methods=['GET', 'POST'])
def handle_data():
    # 获取解析后的请求信息
    req_info = parse_request(request)
    
    return jsonify({
        'ip': req_info.client_ip,
        'path': req_info.path,
        'method': req_info.method,
        'headers': req_info.headers
    })
```

### 自定义规则

```python
from src.rules import Rule, RulesManager
from src.core import WAFInterceptor

# 创建规则
custom_rule = Rule({
    "name": "block_admin",
    "description": "阻止/admin路径",
    "action": "block",
    "priority": 10,
    "conditions": [
        {"type": "path", "operator": "startswith", "value": "/admin"}
    ],
    "enabled": True
})

# 添加规则
rules_manager.add_rule(custom_rule)
```

### 自定义拦截器

```python
from flask import g
from src.core import WAFInterceptor

interceptor = WAFInterceptor(app)

@interceptor.before_request
def custom_check(request_info, normalized_data):
    # 自定义检查逻辑
    if normalized_data.get('path', '').startswith('/protected'):
        if not g.get('is_authenticated'):
            return jsonify({'error': 'Unauthorized'}), 401
    return None
```

---

## 版本历史

| 版本 | 日期 | 描述 |
|------|------|------|
| 1.0.0 | 2024 | 初始版本 |
