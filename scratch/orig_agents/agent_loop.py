import json
import time
import logging
from typing import Dict, List, Tuple, Optional, Any
import httpx

from agents.config import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    LLM_TIMEOUT,
    LLM_KEEP_ALIVE,
    LLM_NUM_CTX,
    LLM_NUM_PREDICT,
    LLM_NUM_THREAD,
    LLM_TEMPERATURE,
    LLM_THINKING,
    AGENT_MAX_STEPS
)
from agents.tools import AgentTool
from agents.models import ToolCallRecord, ReActStepRecord, WindowStats
from agents.state import system_state
from agents.security import sanitize_text

logger = logging.getLogger("agent_loop")


class AgentLoop:
    """
    Özel JSON ReAct Döngüsü (Yöntem B):
    Ollama `format` parametresi üzerinden GBNF JSON Schema kısıtlaması uygular.
    Her adımda:
      1. Modelden şema-zorunlu {thought, action, action_input} JSON üretilir (thought daima action'dan önce gelir).
      2. Kod aracı çalıştırır, güvenlik kontrollerini ve sanitizasyonu uygular.
      3. Observation modele geri beslenir.
      4. 'final_decision' eylemi geldiğinde veya adım sınırına ulaşıldığında döngü tamamlanır.
    """

    def __init__(
        self,
        agent_name: str,
        system_prompt: str,
        tools: Dict[str, AgentTool],
        base_url: str = OLLAMA_BASE_URL,
        model: str = OLLAMA_MODEL,
        max_steps: int = AGENT_MAX_STEPS,
        timeout: float = LLM_TIMEOUT
    ):
        self.agent_name = agent_name
        self.system_prompt = system_prompt
        self.tools = tools
        self.base_url = base_url
        self.model = model
        self.max_steps = max_steps
        self.timeout = timeout
        self.supports_think_param = True

        # Build GBNF JSON Schema with 'thought' strictly ordered before 'action'
        self.react_schema = self._get_schema(force_final_decision=False)

    def _get_schema(self, force_final_decision: bool = False) -> dict:
        """
        Ollama GBNF kısıtı için JSON Schema üretir.
        force_final_decision=True ise 'action' enum'ı yalnızca ['final_decision'] olur.
        """
        action_enum = ["final_decision"] if force_final_decision else (list(self.tools.keys()) + ["final_decision"])
        return {
            "type": "object",
            "properties": {
                "thought": {
                    "type": "string",
                    "maxLength": 280,
                    "description": "Kısa adım muhakemesi ve hipotez (en fazla 2 cümle)."
                },
                "action": {
                    "type": "string",
                    "enum": action_enum,
                    "description": "Çalıştırılacak araç adı veya 'final_decision'"
                },
                "action_input": {
                    "type": "object",
                    "description": "Seçilen aracın argümanları veya final_decision detay nesnesi"
                }
            },
            "required": ["thought", "action", "action_input"]
        }

    def _call_ollama(self, messages: List[dict], schema: Optional[dict] = None) -> Optional[dict]:
        url = f"{self.base_url}/api/chat"

        options = {
            "temperature": LLM_TEMPERATURE,
            "num_ctx": LLM_NUM_CTX,
            "num_predict": LLM_NUM_PREDICT,
            "num_thread": LLM_NUM_THREAD
        }

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": schema or self.react_schema,
            "keep_alive": LLM_KEEP_ALIVE,
            "options": options
        }

        # Handle thinking disabled if supported
        if not LLM_THINKING and self.supports_think_param:
            payload["think"] = False

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload)
                if resp.status_code == 400 and "think" in payload and self.supports_think_param:
                    # Retry once without think param if Ollama version rejects it
                    self.supports_think_param = False
                    payload.pop("think", None)
                    resp = client.post(url, json=payload)

                if resp.status_code == 200:
                    data = resp.json()
                    content = data.get("message", {}).get("content", "").strip()
                    try:
                        return json.loads(content)
                    except json.JSONDecodeError:
                        logger.warning("[%s] Ollama çıktısı JSON olarak ayrıştırılamadı: %s", self.agent_name, content[:120])
                        return None
                else:
                    logger.warning("[%s] Ollama HTTP %d: %s", self.agent_name, resp.status_code, resp.text[:120])
                    return None
        except Exception as e:
            logger.warning("[%s] Ollama çağrı hatası: %s", self.agent_name, str(e))
            return None

    def _normalize_tool_args(self, action: str, args: dict) -> dict:
        normalized = dict(args)
        # Parameter aliases for robust tool execution
        if action == "check_allowlist":
            if "ip" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("ip")
            elif "target_ip" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("target_ip")
            elif "ip_address" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("ip_address")
        elif action in ("inspect_ip_payloads", "query_ip_history", "check_beaconing", "check_data_volume", "check_lateral_movement"):
            if "target" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("target")
            elif "target_ip" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("target_ip")
            elif "ip_address" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("ip_address")
        elif action == "check_service_latency":
            if "service" in normalized and "service_name" not in normalized:
                normalized["service_name"] = normalized.pop("service")
            elif "target" in normalized and "service_name" not in normalized:
                normalized["service_name"] = normalized.pop("target")
        return normalized

    def _sanitize_args(self, args: dict) -> dict:
        sanitized = {}
        for k, v in args.items():
            if isinstance(v, str):
                sanitized[k] = sanitize_text(v, max_length=120)
            elif isinstance(v, (int, float, bool)):
                sanitized[k] = v
            elif isinstance(v, list):
                sanitized[k] = [sanitize_text(i, max_length=60) if isinstance(i, str) else i for i in v[:10]]
            elif isinstance(v, dict):
                sanitized[k] = self._sanitize_args(v)
            else:
                sanitized[k] = v
        return sanitized

    def run(
        self,
        case_prompt: str,
        current_window: Optional[WindowStats] = None,
        memory_summary: str = "",
        extra_instructions: str = ""
    ) -> Tuple[dict, List[ReActStepRecord], List[ToolCallRecord]]:
        """
        ReAct döngüsünü başlatır ve adım adım yürütür.
        Dönüş: (final_decision_dict, react_steps, tool_calls)
        """
        react_steps: List[ReActStepRecord] = []
        tool_calls: List[ToolCallRecord] = []

        system_content = self.system_prompt
        if memory_summary:
            system_content += f"\n\n[SİSTEM HAFIZASI & ÖNCEKİ KARARLAR]\n{memory_summary}"
        if extra_instructions:
            system_content += f"\n\n[ÖZEL TALİMATLAR]\n{extra_instructions}"

        messages: List[dict] = [
            {"role": "system", "content": system_content},
            {"role": "user", "content": case_prompt}
        ]

        step_count = 0
        seen_tools: Dict[str, Any] = {}

        while step_count < self.max_steps:
            step_count += 1
            is_final_step = (step_count >= self.max_steps)
            remaining_steps = max(0, self.max_steps - step_count)

            if is_final_step:
                final_notice = (
                    f"\n\n[DİKKAT: Bu son adımdır ({step_count}/{self.max_steps}). "
                    f"Başka araç çağıramazsın. Eldeki delillerle ŞİMDİ 'action': 'final_decision' vermek zorundasın.]"
                )
                if messages and messages[-1]["role"] == "user":
                    messages[-1]["content"] += final_notice
                else:
                    messages.append({"role": "user", "content": final_notice.strip()})
                current_schema = self._get_schema(force_final_decision=True)
            else:
                current_schema = self._get_schema(force_final_decision=False)

            t_step_start = time.time()
            llm_response = self._call_ollama(messages, schema=current_schema)
            step_duration_ms = round((time.time() - t_step_start) * 1000, 1)

            if not llm_response:
                # LLM timeout or error: safe fallback
                fallback_reason = "LLM zaman aşımı veya bağlantı hatası oluştu; güvenli gözlem moduna geçildi."
                system_state.log_thought(self.agent_name, fallback_reason, level="WARN")
                fallback_decision = {
                    "action": "final_decision",
                    "threat_type": "NORMAL",
                    "is_threat": False,
                    "proposal": "observe",
                    "verdict": "APPROVED",
                    "approved_action": "observe",
                    "reason": fallback_reason,
                    "confidence": 0.5
                }
                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=fallback_reason,
                    action="final_decision",
                    action_input=fallback_decision,
                    observation=None,
                    duration_ms=step_duration_ms
                ))
                return fallback_decision, react_steps, tool_calls

            thought = llm_response.get("thought", "").strip()
            action = llm_response.get("action", "").strip()
            action_input = llm_response.get("action_input", {})
            if not isinstance(action_input, dict):
                action_input = {"raw_value": action_input}

            # Check if this is the final decision
            if action == "final_decision":
                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action="final_decision",
                    action_input=action_input,
                    observation="Nihai karar kaydedildi.",
                    duration_ms=step_duration_ms
                ))
                system_state.log_thought(
                    self.agent_name,
                    f"🎯 [Nihai Karar]: {thought}",
                    level="INFO"
                )
                return action_input, react_steps, tool_calls

            # Check if action is a registered tool
            if action in self.tools:
                tool = self.tools[action]
                normalized_input = self._normalize_tool_args(action, action_input)
                sanitized_input = self._sanitize_args(normalized_input)

                # Filter extraneous arguments not defined in tool's parameter schema
                if tool.parameters and "properties" in tool.parameters:
                    allowed_keys = set(tool.parameters["properties"].keys())
                    filtered_input = {k: v for k, v in sanitized_input.items() if k in allowed_keys}
                    exec_input = filtered_input if filtered_input or not sanitized_input else sanitized_input
                else:
                    exec_input = sanitized_input

                # Tool deduplication check
                cache_key = f"{action}:{json.dumps(exec_input, sort_keys=True)}"
                if cache_key in seen_tools:
                    prev_out = seen_tools[cache_key]
                    warning_output = {
                        "warning": "Bu sonucu zaten aldın. Lütfen farklı bir araç seçin veya eldeki delillerle 'final_decision' verin.",
                        "previous_result": prev_out
                    }
                    tool_record = ToolCallRecord(
                        tool_name=action,
                        arguments=exec_input,
                        output=warning_output,
                        duration_ms=0.0
                    )
                    system_state.log_thought(
                        self.agent_name,
                        f"⚠️ [Mükerrer Araç Engellendi]: {action}({exec_input}) daha önce çağrılmıştı, önbellekten uyarı döndürüldü.",
                        level="WARN"
                    )
                else:
                    t_tool_start = time.time()
                    try:
                        tool_record = tool.func(**exec_input)
                    except TypeError as te:
                        # Parameter mismatch: try calling with no args if tool accepts none, or format error
                        try:
                            tool_record = tool.func()
                        except Exception:
                            tool_record = ToolCallRecord(
                                tool_name=action,
                                arguments=exec_input,
                                output={"error": f"Parametre hatası: {str(te)}"},
                                duration_ms=round((time.time() - t_tool_start) * 1000, 1)
                            )
                    except Exception as e:
                        tool_record = ToolCallRecord(
                            tool_name=action,
                            arguments=exec_input,
                            output={"error": f"Araç çalıştırma hatası: {str(e)}"},
                            duration_ms=round((time.time() - t_tool_start) * 1000, 1)
                        )
                    seen_tools[cache_key] = tool_record.output

                tool_calls.append(tool_record)

                obs_summary = json.dumps(tool_record.output, ensure_ascii=False)
                # Keep observation concise for prompt context efficiency (<= 350 chars)
                if len(obs_summary) > 350:
                    obs_summary = obs_summary[:350] + "... [kısaltıldı]"

                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action=action,
                    action_input=exec_input,
                    observation=tool_record.output,
                    duration_ms=step_duration_ms
                ))

                system_state.log_thought(
                    self.agent_name,
                    f"🔧 [ReAct Adım {step_count}]: {thought} ➔ Araç: {action}({exec_input})",
                    level="INFO"
                )

                # Append assistant step and user observation to message history
                messages.append({
                    "role": "assistant",
                    "content": json.dumps({
                        "thought": thought,
                        "action": action,
                        "action_input": exec_input
                    }, ensure_ascii=False)
                })
                messages.append({
                    "role": "user",
                    "content": f"Gözlem ({action} çıktısı):\n{obs_summary}\n[Kalan adım hakkın: {remaining_steps}]. Delil yeterliyse hemen 'final_decision' ver, aksi halde sonraki adımı seç."
                })

            else:
                # Unknown action: guide the model back to valid tools
                avail_tools = list(self.tools.keys()) + ["final_decision"]
                err_msg = f"Geçersiz araç '{action}'. Kullanılabilir araçlar: {avail_tools}. Lütfen bu listeden bir araç veya 'final_decision' seçin."
                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action=action,
                    action_input=action_input,
                    observation=err_msg,
                    duration_ms=step_duration_ms
                ))

                messages.append({
                    "role": "assistant",
                    "content": json.dumps({
                        "thought": thought,
                        "action": action,
                        "action_input": action_input
                    }, ensure_ascii=False)
                })
                messages.append({
                    "role": "user",
                    "content": err_msg
                })

        # Step limit reached without final_decision: safe fallback to observe
        limit_msg = f"Maksimum adım sınırına ({self.max_steps}) ulaşıldı; güvenli sonuç 'observe' olarak belirlendi."
        system_state.log_thought(self.agent_name, limit_msg, level="WARN")
        fallback_decision = {
            "action": "final_decision",
            "threat_type": "NORMAL",
            "is_threat": False,
            "proposal": "observe",
            "verdict": "APPROVED",
            "approved_action": "observe",
            "reason": limit_msg,
            "confidence": 0.5
        }
        react_steps.append(ReActStepRecord(
            step_number=step_count + 1,
            thought=limit_msg,
            action="final_decision",
            action_input=fallback_decision,
            observation=None,
            duration_ms=0.0
        ))
        return fallback_decision, react_steps, tool_calls
