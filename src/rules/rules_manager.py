"""
规则管理模块
提供基础的规则存储和匹配功能
"""

import json
from typing import Any, Dict, List, Optional, Tuple
from pathlib import Path

from config import config
from src.utils.logger import waf_logger


class Rule:
    """
    WAF规则类
    
    规则格式:
        {
            "name": "规则名称",
            "description": "规则描述",
            "action": "allow|block|log",
            "priority": 10,  # 优先级，数字越小优先级越高
            "conditions": [
                {
                    "type": "path|header|query|body|ip|method",
                    "operator": "eq|neq|contains|regex|match",
                    "value": "匹配值"
                }
            ],
            "enabled": true
        }
    """
    
    def __init__(self, rule_data: Dict[str, Any]):
        """
        初始化规则
        
        Args:
            rule_data: 规则数据字典
        """
        self.name = rule_data.get("name", "unnamed_rule")
        self.description = rule_data.get("description", "")
        self.action = rule_data.get("action", "log")
        self.priority = rule_data.get("priority", 100)
        self.conditions = rule_data.get("conditions", [])
        self.enabled = rule_data.get("enabled", True)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "name": self.name,
            "description": self.description,
            "action": self.action,
            "priority": self.priority,
            "conditions": self.conditions,
            "enabled": self.enabled,
        }
    
    def matches(self, request_info: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """
        检查请求是否匹配此规则
        
        Args:
            request_info: 请求信息字典
            
        Returns:
            Tuple[bool, Optional[str]]: (是否匹配, 匹配的条件名)
        """
        if not self.enabled:
            return False, None
        
        for condition in self.conditions:
            if self._check_condition(condition, request_info):
                return True, condition.get("type", "unknown")
        
        return False, None
    
    def _check_condition(self, condition: Dict[str, Any], request_info: Dict[str, Any]) -> bool:
        """
        检查单个条件
        
        Args:
            condition: 条件配置
            request_info: 请求信息
            
        Returns:
            bool: 是否匹配
        """
        cond_type = condition.get("type", "")
        operator = condition.get("operator", "eq")
        value = condition.get("value", "")
        
        # 获取要检查的数据
        target = self._get_target_value(cond_type, request_info)
        
        if target is None:
            return False
        
        return self._compare(target, operator, value)
    
    def _get_target_value(self, cond_type: str, request_info: Dict[str, Any]) -> Any:
        """
        获取要检查的目标值
        
        Args:
            cond_type: 条件类型
            request_info: 请求信息
            
        Returns:
            目标值
        """
        if cond_type == "path":
            return request_info.get("path", "")
        elif cond_type == "method":
            return request_info.get("method", "")
        elif cond_type == "ip":
            return request_info.get("client_ip", "")
        elif cond_type == "query":
            return request_info.get("query_string", "")
        elif cond_type == "header":
            header_name = request_info.get("headers", {}).get("host", "")
            return header_name
        elif cond_type == "user_agent":
            return request_info.get("headers", {}).get("user-agent", "")
        else:
            return None
    
    def _compare(self, target: Any, operator: str, value: Any) -> bool:
        """
        比较目标值和条件值
        
        Args:
            target: 目标值
            operator: 操作符
            value: 条件值
            
        Returns:
            bool: 比较结果
        """
        import re
        
        if operator == "eq":
            return str(target) == str(value)
        elif operator == "neq":
            return str(target) != str(value)
        elif operator == "contains":
            return str(value) in str(target)
        elif operator == "not_contains":
            return str(value) not in str(target)
        elif operator == "startswith":
            return str(target).startswith(str(value))
        elif operator == "endswith":
            return str(target).endswith(str(value))
        elif operator == "regex":
            try:
                return bool(re.search(str(value), str(target)))
            except re.error:
                return False
        elif operator == "match":
            # 完整匹配
            return re.fullmatch(str(value), str(target)) is not None
        else:
            return False


class RulesManager:
    """
    规则管理器
    
    提供规则的加载、存储和匹配功能
    """
    
    def __init__(self, storage: str = "memory"):
        """
        初始化规则管理器
        
        Args:
            storage: 存储方式 ("memory" 或 "file")
        """
        self.storage = storage
        self.rules: Dict[str, Rule] = {}
        self.rules_order: List[str] = []  # 按优先级排序的规则名
        
        if storage == "file":
            self._load_from_file()
        else:
            self._init_default_rules()
    
    def _init_default_rules(self):
        """初始化默认规则"""
        # 允许健康检查路径
        self.add_rule(Rule({
            "name": "allow_health_check",
            "description": "允许健康检查端点",
            "action": "allow",
            "priority": 10,
            "conditions": [
                {"type": "path", "operator": "eq", "value": "/health"},
                {"type": "path", "operator": "eq", "value": "/ping"},
            ],
            "enabled": True
        }))
        
        # 阻止SQL注入模式（示例规则）
        self.add_rule(Rule({
            "name": "block_sql_injection",
            "description": "阻止简单的SQL注入尝试",
            "action": "block",
            "priority": 20,
            "conditions": [
                {"type": "query", "operator": "contains", "value": "UNION SELECT"},
                {"type": "query", "operator": "contains", "value": "' OR '1'='1"},
                {"type": "query", "operator": "contains", "value": "--"},
            ],
            "enabled": True
        }))
        
        # 阻止XSS模式（示例规则）
        self.add_rule(Rule({
            "name": "block_xss",
            "description": "阻止简单的XSS尝试",
            "action": "block",
            "priority": 30,
            "conditions": [
                {"type": "query", "operator": "contains", "value": "<script>"},
                {"type": "query", "operator": "contains", "value": "javascript:"},
            ],
            "enabled": True
        }))
        
        # 阻止路径遍历
        self.add_rule(Rule({
            "name": "block_path_traversal",
            "description": "阻止路径遍历攻击",
            "action": "block",
            "priority": 40,
            "conditions": [
                {"type": "path", "operator": "contains", "value": "../"},
                {"type": "path", "operator": "contains", "value": "..\\"},
            ],
            "enabled": True
        }))
    
    def _load_from_file(self):
        """从文件加载规则"""
        rules_file = config.RULES_FILE
        
        if rules_file.exists():
            try:
                with open(rules_file, 'r', encoding='utf-8') as f:
                    rules_data = json.load(f)
                    for rule_data in rules_data:
                        self.add_rule(Rule(rule_data))
            except Exception as e:
                waf_logger.error(f"加载规则文件失败: {e}")
                self._init_default_rules()
        else:
            self._init_default_rules()
    
    def _save_to_file(self):
        """保存规则到文件"""
        if self.storage != "file":
            return
        
        rules_file = config.RULES_FILE
        rules_file.parent.mkdir(parents=True, exist_ok=True)
        
        try:
            with open(rules_file, 'w', encoding='utf-8') as f:
                json.dump(
                    [self.rules[name].to_dict() for name in self.rules_order],
                    f,
                    ensure_ascii=False,
                    indent=2
                )
        except Exception as e:
            waf_logger.error(f"保存规则文件失败: {e}")
    
    def add_rule(self, rule: Rule) -> bool:
        """
        添加规则
        
        Args:
            rule: Rule对象
            
        Returns:
            bool: 是否添加成功
        """
        if rule.name in self.rules:
            waf_logger.warning(f"规则已存在，覆盖: {rule.name}")
        
        self.rules[rule.name] = rule
        
        # 更新排序列表
        if rule.name not in self.rules_order:
            self.rules_order.append(rule.name)
        
        # 按优先级重新排序
        self.rules_order.sort(key=lambda x: self.rules[x].priority)
        
        # 如果使用文件存储，保存到文件
        if self.storage == "file":
            self._save_to_file()
        
        return True
    
    def remove_rule(self, rule_name: str) -> bool:
        """
        移除规则
        
        Args:
            rule_name: 规则名称
            
        Returns:
            bool: 是否移除成功
        """
        if rule_name in self.rules:
            del self.rules[rule_name]
            if rule_name in self.rules_order:
                self.rules_order.remove(rule_name)
            
            if self.storage == "file":
                self._save_to_file()
            
            return True
        
        return False
    
    def get_rule(self, rule_name: str) -> Optional[Rule]:
        """
        获取规则
        
        Args:
            rule_name: 规则名称
            
        Returns:
            Rule对象或None
        """
        return self.rules.get(rule_name)
    
    def get_all_rules(self) -> List[Rule]:
        """
        获取所有规则
        
        Returns:
            List[Rule]: 规则列表（按优先级排序）
        """
        return [self.rules[name] for name in self.rules_order]
    
    def get_rules_by_action(self, action: str) -> List[Rule]:
        """
        获取指定动作的所有规则
        
        Args:
            action: 动作类型
            
        Returns:
            List[Rule]: 规则列表
        """
        return [rule for rule in self.get_all_rules() if rule.action == action]
    
    def check_request(self, request_info: Dict[str, Any]) -> Tuple[str, Optional[Rule], Dict[str, List[str]]]:
        """
        检查请求匹配哪个规则
        
        Args:
            request_info: 请求信息
            
        Returns:
            Tuple[str, Optional[Rule], Dict]: (动作, 匹配的规则, 所有匹配的规则详情)
        """
        matched_rules = {
            "allow": [],
            "block": [],
            "log": []
        }
        
        for rule in self.get_all_rules():
            matched, matched_type = rule.matches(request_info)
            if matched:
                matched_rules[rule.action].append(rule.name)
        
        # 优先级：block > allow > log
        if matched_rules["block"]:
            return "block", self.rules.get(matched_rules["block"][0]), matched_rules
        elif matched_rules["allow"]:
            return "allow", self.rules.get(matched_rules["allow"][0]), matched_rules
        else:
            return config.DEFAULT_ACTION, None, matched_rules
    
    def enable_rule(self, rule_name: str) -> bool:
        """
        启用规则
        
        Args:
            rule_name: 规则名称
            
        Returns:
            bool: 是否成功
        """
        if rule_name in self.rules:
            self.rules[rule_name].enabled = True
            if self.storage == "file":
                self._save_to_file()
            return True
        return False
    
    def disable_rule(self, rule_name: str) -> bool:
        """
        禁用规则
        
        Args:
            rule_name: 规则名称
            
        Returns:
            bool: 是否成功
        """
        if rule_name in self.rules:
            self.rules[rule_name].enabled = False
            if self.storage == "file":
                self._save_to_file()
            return True
        return False
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "storage": self.storage,
            "rules_count": len(self.rules),
            "rules": [rule.to_dict() for rule in self.get_all_rules()]
        }


# 创建全局规则管理器实例
rules_manager = RulesManager(storage=config.RULES_STORAGE)
