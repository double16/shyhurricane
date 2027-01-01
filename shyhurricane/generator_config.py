import argparse
import logging
import os
from math import ceil
from typing import Any, Dict, List, Optional

import requests
from haystack import Document, component
from haystack.components.embedders import OpenAIDocumentEmbedder, OpenAITextEmbedder
from haystack.components.generators.chat import OpenAIChatGenerator
from haystack.core.component import Component
from haystack.dataclasses import ChatMessage, StreamingCallbackT
from haystack.utils import Secret
from haystack_integrations.components.embedders.amazon_bedrock import (
    AmazonBedrockDocumentEmbedder,
    AmazonBedrockTextEmbedder,
)
from haystack_integrations.components.embedders.fastembed import (
    FastembedSparseDocumentEmbedder,
    FastembedSparseTextEmbedder,
)
from haystack_integrations.components.embedders.google_genai import GoogleGenAIDocumentEmbedder, GoogleGenAITextEmbedder
from haystack_integrations.components.embedders.ollama import OllamaDocumentEmbedder, OllamaTextEmbedder
from haystack_integrations.components.embedders.sentence_transformers import (
    SentenceTransformersDocumentEmbedder,
    SentenceTransformersTextEmbedder,
)
from haystack_integrations.components.generators.amazon_bedrock import AmazonBedrockChatGenerator
from haystack_integrations.components.generators.google_genai.chat.chat_generator import GoogleGenAIChatGenerator
from haystack_integrations.components.generators.litellm import LiteLLMChatGenerator
from haystack_integrations.components.generators.ollama import OllamaChatGenerator
from pydantic import BaseModel, Field

from shyhurricane.doc_type_model_map import ModelConfig, doc_type_to_model
from shyhurricane.haystack_lifecycle import GeneratorLifecycle, managed_resource, warmed_generator
from shyhurricane.utils import process_cpu_count

logger = logging.getLogger(__name__)


def add_generator_args(ap: argparse.ArgumentParser):
    ap.add_argument("--ollama-host", help="The location (host:port) for the Ollama service", required=False)
    ap.add_argument("--ollama-model",
                    help="Use Ollama with the specified model (qwen instruct models are recommended), must already be pulled",
                    required=False)
    ap.add_argument("--gemini-model",
                    help="Use Google Gemini with the specified model (gemini-2.5-pro is recommended), API key must be in env var GOOGLE_API_KEY or GEMINI_API_KEY",
                    required=False)
    ap.add_argument("--openai-model",
                    help="Use OpenAI with the specified model (o4-mini is recommended), API key must be in env var OPENAI_API_KEY",
                    required=False)
    ap.add_argument("--litellm-model",
                    help="Use LiteLLM with a provider-qualified model (for example anthropic/claude-sonnet-4-6); provide the provider's API key in its standard environment variable",
                    required=False)
    ap.add_argument("--litellm-api-base",
                    help="Use this LiteLLM API base URL, for example a LiteLLM proxy URL",
                    required=False)
    ap.add_argument("--bedrock-model",
                    help="Use AWS Bedrock with the specified model (anthropic.claude-sonnet-4-5-20250929-v1:0 is recommended), AWS credentials must be provided in the same way as the aws cli",
                    required=False)
    ap.add_argument("--temperature", help="The temperature of the generators", default=TEMPERATURE_DEFAULT, type=float)


TEMPERATURE_DEFAULT: float = 0.2
OLLAMA_HOST_DEFAULT = "localhost:11434"


@component
class ChatGeneratorCompatibilityWrapper(GeneratorLifecycle):
    def __init__(self, chat_generator):
        self._initialize_lifecycle(chat_generator)

    @component.output_types(replies=List[str])
    def run(
            self,
            prompt: str,
            system_prompt: Optional[str] = None,
            generation_kwargs: Optional[Dict[str, Any]] = None,
            streaming_callback: Optional[StreamingCallbackT] = None,
    ) -> Dict[str, Any]:
        self.warm_up()
        messages = []
        if system_prompt:
            messages.append(ChatMessage.from_system(system_prompt))
        messages.append(ChatMessage.from_user(prompt))
        chat_result = self.chat_generator.run(
            messages=messages,
            generation_kwargs=generation_kwargs,
            streaming_callback=streaming_callback,
        )
        text_result = []
        for reply in chat_result.get("replies", []):
            text_result.extend(reply.texts)
        return {"replies": text_result}


@component
class GoogleGenAIGeneratorWithRetry(GeneratorLifecycle):
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("max_retries", 10)
        self._initialize_lifecycle(GoogleGenAIChatGenerator(*args, **kwargs))

    @component.output_types(replies=List[str])
    def run(
            self,
            prompt: str,
            system_prompt: Optional[str] = None,
            generation_kwargs: Optional[Dict[str, Any]] = None,
            safety_settings: Optional[List[Dict[str, Any]]] = None,
            streaming_callback: Optional[StreamingCallbackT] = None,
    ) -> Dict[str, Any]:
        self.warm_up()
        messages = []
        if system_prompt:
            messages.append(ChatMessage.from_system(system_prompt))
        messages.append(ChatMessage.from_user(prompt))
        chat_result = self.chat_generator.run(
            messages=messages,
            generation_kwargs=generation_kwargs,
            safety_settings=safety_settings,
            streaming_callback=streaming_callback,
        )
        text_result = []
        for reply in chat_result.get("replies", []):
            text_result.extend(reply.texts)
        return {"replies": text_result}


class GeneratorConfig(BaseModel):
    ollama_host: Optional[str] = Field(description="The location of the Ollama server", default=None)
    ollama_model: Optional[str] = Field(description="The name of the Ollama model", default=None)
    gemini_model: Optional[str] = Field(description="The name of the Gemini model", default=None)
    openai_model: Optional[str] = Field(description="The name of the OpenAI model", default=None)
    litellm_model: Optional[str] = Field(description="The provider-qualified LiteLLM model name", default=None)
    litellm_api_base: Optional[str] = Field(description="The LiteLLM API base URL", default=None)
    litellm_api_key: Optional[str] = Field(description="The LiteLLM API key", default=None)
    bedrock_model: Optional[str] = Field(description="The name of the AWS Bedrock model", default=None)
    temperature: float = Field(description="The temperature of the generator", default=TEMPERATURE_DEFAULT)

    @staticmethod
    def from_args(args):
        generator_config = GeneratorConfig(
            ollama_host=args.ollama_host or os.environ.get("OLLAMA_HOST", None),
            ollama_model=args.ollama_model or os.environ.get("OLLAMA_MODEL", None),
            gemini_model=args.gemini_model or os.environ.get("GEMINI_MODEL", None),
            openai_model=args.openai_model or os.environ.get("OPENAI_MODEL", None),
            litellm_model=args.litellm_model or os.environ.get("LITELLM_MODEL", None),
            litellm_api_base=args.litellm_api_base or os.environ.get("LITELLM_API_BASE", None),
            litellm_api_key=os.environ.get("LITELLM_API_KEY", None),
            bedrock_model=args.bedrock_model or os.environ.get("BEDROCK_MODEL", None),
            temperature=args.temperature,
        )
        return generator_config

    @staticmethod
    def from_env():
        raw_temperature = os.environ.get("TEMPERATURE", str(TEMPERATURE_DEFAULT))
        try:
            temperature = float(raw_temperature)
        except ValueError as error:
            raise ValueError(f"TEMPERATURE must be a number, got {raw_temperature!r}") from error
        generator_config = GeneratorConfig(
            ollama_host=os.environ.get("OLLAMA_HOST", None),
            ollama_model=os.environ.get("OLLAMA_MODEL", None),
            gemini_model=os.environ.get("GEMINI_MODEL", None),
            openai_model=os.environ.get("OPENAI_MODEL", None),
            litellm_model=os.environ.get("LITELLM_MODEL", None),
            litellm_api_base=os.environ.get("LITELLM_API_BASE", None),
            litellm_api_key=os.environ.get("LITELLM_API_KEY", None),
            bedrock_model=os.environ.get("BEDROCK_MODEL", None),
            temperature=temperature,
        )
        return generator_config

    def ollama_url(self) -> str:
        return "http://" + (self.ollama_host or OLLAMA_HOST_DEFAULT)

    def ollama_pull(self, model_id: str):
        try:
            with requests.post(
                f"{self.ollama_url()}/api/pull",
                json={"model": model_id, "stream": False},
                timeout=(10, 600),
            ) as response:
                response.raise_for_status()
                if error := response.json().get("error"):
                    raise RuntimeError(error)
        except Exception as exc:
            raise RuntimeError(f"Failed to pull Ollama model {model_id}: {exc}") from exc

    def prepare_ollama_models(self):
        """Pull missing required Ollama models before workers or pipelines start."""
        models = set()
        if self.ollama_model and not (
            self.openai_model or self.litellm_model or self.gemini_model or self.bedrock_model
        ):
            models.add(self.ollama_model)
        if self.ollama_model and not (
            self.openai_model or self.gemini_model or self.bedrock_model
        ) and self._embedder_enable_ollama():
            models.update(
                self._embedder_model_name_to_path(config.model_config.model_name)
                for config in doc_type_to_model().values()
            )
        if not models:
            return

        def tagged(model):
            return model if ":" in model.rsplit("/", 1)[-1] else f"{model}:latest"

        try:
            with requests.get(f"{self.ollama_url()}/api/tags", timeout=(10, 30)) as response:
                response.raise_for_status()
                installed = {tagged(item["name"]) for item in response.json()["models"]}
        except Exception as exc:
            raise RuntimeError(f"Failed to list installed Ollama models: {exc}") from exc
        missing = {tagged(model) for model in models} - installed
        for model in sorted(missing):
            self.ollama_pull(model)

    def apply_summarizing_default(self):
        self.ollama_host = self.ollama_host or OLLAMA_HOST_DEFAULT
        if self.ollama_model or self.gemini_model or self.openai_model or self.litellm_model or self.bedrock_model:
            return self
        if os.environ.get("GEMINI_API_KEY", None) or os.environ.get("GOOGLE_API_KEY", None):
            self.gemini_model = "gemini-flash-lite-latest"
        elif os.environ.get("OPENAI_API_KEY", None):
            self.openai_model = "gpt-5-nano"
        elif os.environ.get("AWS_SECRET_ACCESS_KEY", None):
            self.bedrock_model = "us.meta.llama3-2-3b-instruct-v1:0"
        else:
            self.ollama_model = "llama3.2:3b"
        return self

    def check(self):
        assert self.ollama_model or self.gemini_model or self.openai_model or self.litellm_model or self.bedrock_model
        return self

    def describe(self) -> str:
        if self.openai_model:
            return f"OpenAI {self.openai_model}"
        elif self.litellm_model:
            return f"LiteLLM {self.litellm_model}"
        elif self.gemini_model:
            return f"Gemini {self.gemini_model}"
        elif self.bedrock_model:
            return f"Bedrock {self.bedrock_model}"
        else:
            return f"Ollama {self.ollama_model} at {self.ollama_host}"

    @warmed_generator
    def create_generator(self, temperature=None, generation_kwargs=None, response_schema=None,
                         schema_name=None, max_output_tokens=None):
        if response_schema is None:
            return self._create_generator(temperature, generation_kwargs)
        from shyhurricane.structured_generation import StructuredGenerator

        provider = next(name for name in ("openai", "litellm", "gemini", "bedrock", "ollama")
                        if getattr(self, f"{name}_model"))
        model = getattr(self, f"{provider}_model")
        schema = response_schema.model_json_schema()
        name = schema_name or response_schema.__name__

        def factory(structured):
            options = dict(generation_kwargs or {})
            budget_key = {"ollama": "num_predict", "gemini": "max_output_tokens",
                          "bedrock": "maxTokens"}.get(provider, "max_tokens")
            options[budget_key] = max_output_tokens or 1024
            if structured and provider != "ollama":
                options["response_format"] = (
                    schema if provider == "gemini" else
                    {"name": name, "schema": schema} if provider == "bedrock" else
                    {"type": "json_schema", "json_schema": {"name": name, "schema": schema, "strict": True}}
                )
            generator = self._create_generator(temperature, options)
            if provider == "ollama" and structured:
                generator.chat_generator.response_format = schema
            return generator

        endpoint = self.ollama_host if provider == "ollama" else self.litellm_api_base if provider == "litellm" else None
        return StructuredGenerator(factory, response_schema, (provider, endpoint, model))

    def _create_generator(self,
                         temperature: Optional[float] = None,
                         generation_kwargs: Optional[Dict[str, Any]] = None):
        if self.openai_model:
            logger.info("Using OpenAI generator with model %s", self.openai_model)
            if self.openai_model.startswith("o4-mini") or self.openai_model.startswith("gpt-5"):
                temperature = 1.0
            _generation_kwargs = {
                "temperature": self.temperature if temperature is None else temperature,
            }
            return ChatGeneratorCompatibilityWrapper(
                OpenAIChatGenerator(
                    model=self.openai_model,
                    generation_kwargs=_generation_kwargs | (generation_kwargs or {}),
                    max_retries=10,
                )
            )
        elif self.litellm_model:
            logger.info("Using LiteLLM generator with model %s", self.litellm_model)
            _generation_kwargs = {
                "temperature": self.temperature if temperature is None else temperature,
            }
            return ChatGeneratorCompatibilityWrapper(
                LiteLLMChatGenerator(
                    model=self.litellm_model,
                    api_key=Secret.from_token(self.litellm_api_key) if self.litellm_api_key else None,
                    api_base_url=self.litellm_api_base,
                    generation_kwargs=_generation_kwargs | (generation_kwargs or {}),
                )
            )
        elif self.gemini_model:
            logger.info("Using Google Gemini generator with model %s", self.gemini_model)
            _generation_kwargs = {
                "temperature": self.temperature if temperature is None else temperature,
            }
            return GoogleGenAIGeneratorWithRetry(
                model=self.gemini_model,
                generation_kwargs=_generation_kwargs | (generation_kwargs or {}),
            )
        elif self.bedrock_model:
            logger.info("Using AWS Bedrock generator with model %s", self.bedrock_model)
            _generation_kwargs = {
                "temperature": self.temperature if temperature is None else temperature,
            }
            return ChatGeneratorCompatibilityWrapper(
                AmazonBedrockChatGenerator(
                    model=self.bedrock_model,
                    generation_kwargs=_generation_kwargs | (generation_kwargs or {}),
                )
            )
        elif self.ollama_model:
            _generation_kwargs = {
                "temperature": self.temperature if temperature is None else temperature,
            }
            logger.info("Using Ollama generator with model %s at %s", self.ollama_model, self.ollama_host)
            return ChatGeneratorCompatibilityWrapper(
                OllamaChatGenerator(
                    url=self.ollama_url(),
                    model=self.ollama_model,
                    generation_kwargs=_generation_kwargs | (generation_kwargs or {}),
                )
            )
        else:
            raise NotImplementedError

    def _embedder_enable_ollama(self) -> bool:
        # v0.12.11, v0.13.0 - macos has use after free failures
        # v0.14.0 - macos embedding is working
        try:
            resp_version = requests.get(self.ollama_url() + "/api/version")
            resp_version.raise_for_status()
            version = float(".".join(resp_version.json()["version"].split(".")[0:2]))
            return version >= 0.14
        except Exception:
            return False

    def _embedder_model_name_to_path(self, model_name: str) -> str:
        """
        This is a hack. We should have a fixed set of model_purpose like Literal["text","code"], then map to models. This
        method should return the max token length since it is model dependent.
        :param model_name:
        :return:
        """
        if self.openai_model:
            pass
        elif self.gemini_model:
            match model_name:
                case "nomic-embed-text" | "all-MiniLM-L6-v2":
                    return "text-embedding-004"
                case "nomic-embed-code" | "jina-embeddings-v2-base-code":
                    return "gemini-embedding-001"
                case _:
                    return "text-embedding-004"
        elif self.bedrock_model:
            return "amazon.titan-embed-text-v2:0"
        elif self.ollama_model and self._embedder_enable_ollama():
            match model_name:
                case "all-MiniLM-L6-v2":
                    return "mahonzhan/all-MiniLM-L6-v2:latest"
                case "nomic-embed-text":
                    return "nomic-embed-text:latest"
                case "jina-embeddings-v2-base-code":
                    return "unclemusclez/jina-embeddings-v2-base-code:latest"
                case "nomic-embed-code":
                    return "manutic/nomic-embed-code:latest"
                case _:
                    return model_name

        match model_name:
            case "all-MiniLM-L6-v2":
                return "sentence-transformers/all-MiniLM-L6-v2"
            case "nomic-embed-text":
                return "nomic-ai/nomic-embed-text-v1.5"
            case "nomic-embed-code" | "jina-embeddings-v2-base-code":
                return "jinaai/jina-embeddings-v2-base-code"
            # case "nomic-embed-code":  # too large
            #     return "manutic/nomic-embed-code:latest"
            case _:
                return model_name

    @managed_resource
    def create_document_embedder(self, model_config: ModelConfig):
        model_path = self._embedder_model_name_to_path(model_config.model_name)
        if self.openai_model:
            logger.info("Using OpenAI document embedder with model %s", self.openai_model)
            return OpenAIDocumentEmbedder(
                model=self.openai_model,
                progress_bar=False,
            )
        elif self.gemini_model:
            logger.info("Using Google Gemini document embedder with model %s", model_path)
            return GoogleGenAIDocumentEmbedder(
                model=model_path,
                progress_bar=False,
            )
        elif self.bedrock_model:
            logger.info("Using AWS Bedrock document embedder with model %s", model_path)
            return AmazonBedrockDocumentEmbedder(
                model="amazon.titan-embed-text-v2:0",
                progress_bar=False,
            )
        elif self.ollama_model and self._embedder_enable_ollama():
            logger.info("Using Ollama document embedder with model %s at %s", model_path, self.ollama_host)
            return OllamaDocumentEmbedder(
                model=model_path,
                url=self.ollama_url(),
                progress_bar=False,
            )

        logger.info("Using local document embedder with model %s", model_path)
        embedder = SentenceTransformersDocumentEmbedder(
            model=model_path,
            batch_size=1,
            normalize_embeddings=True,
            trust_remote_code=True,
            progress_bar=False,
            model_kwargs={
                "attn_implementation": "eager",
            },
        )
        return embedder

    @managed_resource
    def create_text_embedder(self, model_config: ModelConfig):
        model_path = self._embedder_model_name_to_path(model_config.model_name)
        if self.openai_model:
            logger.info("Using OpenAI text embedder with model %s", self.openai_model)
            return OpenAITextEmbedder(
                model=self.openai_model,
            )
        elif self.gemini_model:
            logger.info("Using Google Gemini text embedder with model %s", model_path)
            return GoogleGenAITextEmbedder(
                model=model_path,
            )
        elif self.bedrock_model:
            logger.info("Using AWS Bedrock text embedder with model %s", model_path)
            return AmazonBedrockTextEmbedder(
                model="amazon.titan-embed-text-v2:0",
            )
        elif self.ollama_model and self._embedder_enable_ollama():
            logger.info("Using Ollama text embedder with model %s at %s", model_path, self.ollama_host)
            return OllamaTextEmbedder(
                model=model_path,
                url=self.ollama_url(),
            )

        logger.info("Using local text embedder with model %s", model_path)
        embedder = SentenceTransformersTextEmbedder(
            model=model_path,
            batch_size=1,
            normalize_embeddings=True,
            trust_remote_code=True,
            progress_bar=False,
            model_kwargs={
                "attn_implementation": "eager",
            },
        )
        return embedder

    def _fastembed_cache_dir(self) -> Optional[str]:
        if "HOME" in os.environ:
            return os.path.join(os.environ["HOME"], ".cache/fastembed")
        return None

    @managed_resource
    def create_sparse_document_embedder(self, model_config: ModelConfig):
        return FastembedSparseDocumentEmbedder(
            model=model_config.model_name,
            cache_dir=self._fastembed_cache_dir(),
            threads=max(1, ceil(process_cpu_count() / 2)),
            batch_size=32,
            parallel=0,
            progress_bar=False,
        )

    @managed_resource
    def create_sparse_text_embedder(self, model_config: ModelConfig):
        return FastembedSparseTextEmbedder(
            model=model_config.model_name,
            cache_dir=self._fastembed_cache_dir(),
            threads=max(1, ceil(process_cpu_count() / 2)),
            parallel=0,
            progress_bar=False,
        )


def safe_embedder(embedder: Component, docs: List[Document]) -> List[Document]:
    """
    Attempts to run the embedding on the documents. If it fails, returns the docs without embeddings. Only use this if
    embeddings are optional.
    """
    try:
        from dataclasses import replace

        from shyhurricane.embedding_chunks import preview

        inputs = [replace(doc, content=preview(doc.content, "jina-embeddings-v2-base-code")) for doc in docs]
        embedded = embedder.run(documents=inputs)["documents"]
        return [replace(doc, embedding=result.embedding) for doc, result in zip(docs, embedded, strict=True)]
    except Exception as e:
        logger.error("Embedding documents, continuing without embeddings: %s", e)
        return docs
