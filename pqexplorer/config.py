"""Configuration, all of it from the environment."""

import os
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation


class ConfigError(Exception):
    pass


def secret(env, name):
    """A value given directly or as a file (NAME_FILE), so that it need not be in the environment"""
    path = env.get(name + "_FILE")
    if path:
        with open(path) as f:
            return f.read().strip()
    return env.get(name, "")


def amount(env, name, default):
    try:
        value = Decimal(env.get(name, default))
    except InvalidOperation:
        raise ConfigError(f"{name} is not a number")
    if not value.is_finite() or value <= 0 or value > 21_000_000 or value != value.quantize(Decimal("0.00000001")):
        raise ConfigError(f"{name} must be positive with at most 8 decimals")
    return value


def integer(env, name, default, least=0):
    try:
        value = int(env.get(name, default))
    except ValueError:
        raise ConfigError(f"{name} is not a whole number")
    if value < least:
        raise ConfigError(f"{name} must be at least {least}")
    return value


@dataclass(frozen=True)
class Config:
    rpc_url: str
    rpc_user: str
    rpc_password: str
    network_name: str
    unit: str
    data_dir: str
    listen_host: str
    listen_port: int
    base_path: str
    proxy_hops: int
    record_dir: str
    faucet_rpc_url: str
    faucet_rpc_user: str
    faucet_rpc_password: str
    faucet_wallet: str
    faucet_amount: Decimal
    faucet_address_cooldown: int
    faucet_ip_cooldown: int
    faucet_daily_cap: Decimal
    faucet_pq_wallet: str
    faucet_pq_fee: Decimal

    @property
    def faucet_enabled(self):
        return bool(self.faucet_rpc_url)


def load(env=None):
    env = os.environ if env is None else env
    rpc_url = env.get("PQX_RPC_URL", "")
    if not rpc_url:
        raise ConfigError("PQX_RPC_URL is not set (for example http://dashd:19998)")
    base = "/" + env.get("PQX_BASE_PATH", "").strip("/")
    faucet_url = env.get("PQX_FAUCET_RPC_URL", "")
    faucet_amount = amount(env, "PQX_FAUCET_AMOUNT", "1")
    faucet_cap = amount(env, "PQX_FAUCET_DAILY_CAP", "500")
    if faucet_url:
        if not env.get("PQX_FAUCET_WALLET"):
            raise ConfigError("PQX_FAUCET_WALLET is not set: the faucet pays from a wallet of its own")
        if faucet_cap < faucet_amount:
            raise ConfigError("PQX_FAUCET_DAILY_CAP is below PQX_FAUCET_AMOUNT")
        if env.get("PQX_FAUCET_PQ_WALLET") == env.get("PQX_FAUCET_WALLET"):
            raise ConfigError("PQX_FAUCET_PQ_WALLET must be another wallet than PQX_FAUCET_WALLET")
    return Config(
        rpc_url=rpc_url,
        rpc_user=env.get("PQX_RPC_USER", ""),
        rpc_password=secret(env, "PQX_RPC_PASSWORD"),
        network_name=env.get("PQX_NETWORK_NAME", "devnet")[:40],
        unit=env.get("PQX_UNIT", "tDASH")[:12],
        data_dir=env.get("PQX_DATA_DIR", "/data"),
        listen_host=env.get("PQX_LISTEN_HOST", "0.0.0.0"),
        listen_port=integer(env, "PQX_LISTEN_PORT", "8080", 1),
        base_path="" if base == "/" else base,
        proxy_hops=integer(env, "PQX_PROXY_HOPS", "0"),
        record_dir=env.get("PQX_RPC_RECORD_DIR", ""),
        faucet_rpc_url=faucet_url,
        faucet_rpc_user=env.get("PQX_FAUCET_RPC_USER", ""),
        faucet_rpc_password=secret(env, "PQX_FAUCET_RPC_PASSWORD"),
        faucet_wallet=env.get("PQX_FAUCET_WALLET", ""),
        faucet_amount=faucet_amount,
        faucet_address_cooldown=integer(env, "PQX_FAUCET_ADDRESS_COOLDOWN", "3600"),
        faucet_ip_cooldown=integer(env, "PQX_FAUCET_IP_COOLDOWN", "600"),
        faucet_daily_cap=faucet_cap,
        faucet_pq_wallet=env.get("PQX_FAUCET_PQ_WALLET", ""),
        faucet_pq_fee=amount(env, "PQX_FAUCET_PQ_FEE", "0.001"),
    )
