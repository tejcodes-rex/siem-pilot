"""
Groq LLM service for natural language processing
"""
import logging
import json
from typing import Dict, List, Optional, Any
from groq import Groq
from app.core.config import settings

logger = logging.getLogger(__name__)


class OllamaService:
    """Service for Groq LLM interactions (keeping class name for backward compatibility)"""

    def __init__(self):
        """Initialize Groq service"""
        self.api_key = settings.GROQ_API_KEY
        self.model = settings.LLM_MODEL
        self.temperature = settings.LLM_TEMPERATURE
        self.max_tokens = settings.LLM_MAX_TOKENS
        self.client = Groq(api_key=self.api_key) if self.api_key else None

    async def check_health(self) -> bool:
        """Check if Groq service is healthy"""
        try:
            if not self.client:
                logger.error("Groq client not initialized. API key missing.")
                return False

            # Try a simple API call to verify connectivity
            response = self.client.chat.completions.create(
                messages=[{"role": "user", "content": "test"}],
                model=self.model,
                max_tokens=5
            )
            logger.info(f"Groq service healthy, model {self.model} available")
            return True
        except Exception as e:
            logger.error(f"Failed to check Groq health: {e}")
            return False

    async def query(self, prompt: str, system_prompt: Optional[str] = None) -> str:
        """
        Simple query method for quick LLM interactions

        Args:
            prompt: User prompt
            system_prompt: Optional system prompt

        Returns:
            LLM response
        """
        return await self.generate(prompt, system_prompt=system_prompt)

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stream: bool = False
    ) -> str:
        """
        Generate text completion from Groq

        Args:
            prompt: User prompt
            system_prompt: System prompt for context
            temperature: Sampling temperature
            max_tokens: Maximum tokens to generate
            stream: Whether to stream response (not supported yet)

        Returns:
            Generated text
        """
        if temperature is None:
            temperature = self.temperature
        if max_tokens is None:
            max_tokens = self.max_tokens

        if not self.client:
            return "Error: Groq API key not configured"

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        try:
            response = self.client.chat.completions.create(
                messages=messages,
                model=self.model,
                temperature=temperature,
                max_tokens=max_tokens
            )
            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"Failed to generate from Groq: {e}")
            return f"Error: {str(e)}"

    async def chat(
        self,
        messages: List[Dict[str, str]],
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None
    ) -> str:
        """
        Chat completion with conversation history

        Args:
            messages: List of message dictionaries with 'role' and 'content'
            temperature: Sampling temperature
            max_tokens: Maximum tokens to generate

        Returns:
            Assistant response
        """
        if temperature is None:
            temperature = self.temperature
        if max_tokens is None:
            max_tokens = self.max_tokens

        if not self.client:
            return "Error: Groq API key not configured"

        try:
            response = self.client.chat.completions.create(
                messages=messages,
                model=self.model,
                temperature=temperature,
                max_tokens=max_tokens
            )
            return response.choices[0].message.content

        except Exception as e:
            logger.error(f"Failed to chat with Groq: {e}")
            return f"Error: {str(e)}"

    async def analyze_security_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a security event using LLM

        Args:
            event: Security event data

        Returns:
            Analysis results
        """
        system_prompt = """You are an expert cybersecurity analyst assistant.
        Analyze security events and provide:
        1. Severity assessment (critical, high, medium, low)
        2. Threat description
        3. Potential impact
        4. Recommended actions
        5. MITRE ATT&CK techniques if applicable

        Respond in JSON format."""

        prompt = f"""Analyze this security event:

Event Data:
{json.dumps(event, indent=2)}

Provide a comprehensive security analysis."""

        response = await self.generate(prompt, system_prompt=system_prompt, temperature=0.2)

        try:
            # Try to parse JSON response
            analysis = json.loads(response)
            return analysis
        except json.JSONDecodeError:
            # Return text response if not valid JSON
            return {
                "analysis": response,
                "severity": "medium",
                "raw_response": True
            }

    async def answer_security_query(
        self,
        query: str,
        context: Optional[Dict[str, Any]] = None,
        conversation_history: Optional[List[Dict[str, str]]] = None
    ) -> str:
        """
        Answer security-related natural language query

        Args:
            query: User's natural language question
            context: Additional context (logs, alerts, etc.)
            conversation_history: Previous conversation messages

        Returns:
            Assistant response
        """
        system_prompt = """You are a helpful SIEM assistant specialized in cybersecurity analysis.
        You help security analysts investigate incidents, understand threats, and analyze logs.

        FORMAT YOUR RESPONSES WITH CLEAR STRUCTURE (NO MARKDOWN):

        Use this exact format:

        SUMMARY:
        [2-3 sentence overview]

        KEY FINDINGS:
        • Finding 1
        • Finding 2
        • Finding 3

        ANALYSIS:
        • Analysis point 1
        • Analysis point 2

        MITRE ATT&CK:
        • Technique Name (ID): Description

        RECOMMENDATIONS:
        1. Action item 1
        2. Action item 2
        3. Action item 3

        RULES:
        - Use section headers in ALL CAPS followed by colon
        - Use • for bullet points (not - or *)
        - Use numbers for recommendations
        - NO markdown syntax (no ** or ### or _)
        - Keep responses concise and scannable
        - Cite specific IPs, ports, timestamps from context"""

        messages = []

        # Add system prompt
        messages.append({"role": "system", "content": system_prompt})

        # Add conversation history if available
        if conversation_history:
            messages.extend(conversation_history)

        # Add context if provided
        if context:
            context_text = f"\n\nContext:\n{json.dumps(context, indent=2)}"
            query = query + context_text

        # Add user query
        messages.append({"role": "user", "content": query})

        return await self.chat(messages, temperature=0.3)

    async def generate_report_summary(
        self,
        findings: List[Dict[str, Any]],
        report_type: str = "executive"
    ) -> str:
        """
        Generate executive summary for security report

        Args:
            findings: List of security findings
            report_type: Type of report (executive, technical, etc.)

        Returns:
            Generated summary
        """
        system_prompt = f"""You are an expert security report writer.
        Generate a concise {report_type} summary of security findings.

        For executive summaries:
        - Focus on business impact
        - Use clear, non-technical language
        - Highlight key risks and recommendations

        For technical summaries:
        - Include technical details
        - Reference specific techniques and IOCs
        - Provide detailed remediation steps"""

        prompt = f"""Generate a {report_type} summary for these security findings:

{json.dumps(findings, indent=2)}

Provide a professional, well-structured summary."""

        return await self.generate(prompt, system_prompt=system_prompt, temperature=0.5)

    async def extract_iocs(self, text: str) -> Dict[str, List[str]]:
        """
        Extract Indicators of Compromise from text

        Args:
            text: Input text to analyze

        Returns:
            Dictionary of IOC types and their values
        """
        system_prompt = """You are a SIEM security analyst assistant.

CRITICAL FORMATTING RULES - YOU MUST FOLLOW EXACTLY:
- DO NOT use asterisks (* or **) for emphasis
- DO NOT use underscores (_ or __)
- DO NOT use markdown formatting
- DO NOT use hashtags (#, ##, ###)
- Use plain text only with clear spacing

RESPONSE FORMAT:

SUMMARY:
[Write 2-3 sentences explaining what you found]

KEY FINDINGS:
- Finding 1
- Finding 2
- Finding 3

ANALYSIS:
- Analysis point 1
- Analysis point 2
- Analysis point 3

MITRE ATT&CK TECHNIQUES:
- Technique Name (T1234): Brief description
- Another Technique (T5678): Brief description

RECOMMENDATIONS:
1. First recommendation
2. Second recommendation
3. Third recommendation

EXAMPLE (follow this EXACTLY):

SUMMARY:
Detected 188 failed SSH login attempts from IP 91.195.240.94 targeting multiple internal systems. All attempts used common admin usernames and occurred within a 4-minute window.

KEY FINDINGS:
- 188 total failed login attempts
- Source IP: 91.195.240.94
- Target service: SSH on port 22
- Usernames attempted: admin, root, administrator
- Time window: 08:14:09 to 08:18:09

ANALYSIS:
- Automated attack pattern detected
- Multiple destination IPs targeted: 172.16.5.99, 192.168.100.23, 10.10.10.50
- Sequential username attempts indicate dictionary attack
- All attempts successfully blocked by authentication system

MITRE ATT&CK TECHNIQUES:
- Brute Force (T1110): Password guessing attack against SSH service
- Valid Accounts (T1078): Attempting to access admin accounts

RECOMMENDATIONS:
1. Block source IP 91.195.240.94 at the firewall immediately
2. Implement rate limiting: max 3 SSH attempts per minute per IP
3. Enable fail2ban with 10-minute lockout after 5 failed attempts
4. Review all systems for any successful logins from this IP
5. Consider disabling root SSH access entirely

Remember: Use PLAIN TEXT only. No asterisks, no markdown, no special formatting."""

        prompt = f"""Extract all Indicators of Compromise from this text:

{text}

Return JSON with categorized IOCs."""

        response = await self.generate(prompt, system_prompt=system_prompt, temperature=0.1)

        try:
            iocs = json.loads(response)
            return iocs
        except json.JSONDecodeError:
            return {"error": "Failed to parse IOCs", "raw_response": response}


# Global instance
ollama_service = OllamaService()
