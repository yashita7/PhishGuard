"""
PhishGuard M3 - Digital Signature Module
HMAC-SHA256 signing for analysis records
Ensures integrity and authenticity of analysis results
"""

import hmac
import hashlib
import json
import base64
from typing import Dict, Any


def _serialize_for_signing(record: Dict[str, Any]) -> bytes:
    """
    Serialize a record for signing, excluding the signature field and MongoDB _id.
    
    Args:
        record: Dictionary to serialize
        
    Returns:
        Canonical JSON bytes for signing
    """
    # Create a copy without the signature field and MongoDB _id
    record_copy = {k: v for k, v in record.items() if k not in ('signature', '_id')}
    
    # Sort keys for canonical representation
    canonical_json = json.dumps(record_copy, sort_keys=True, separators=(',', ':'))
    
    return canonical_json.encode('utf-8')


def sign(record: Dict[str, Any], secret: bytes) -> str:
    """
    Generate HMAC-SHA256 signature for a record.
    
    The signature is computed over the canonical JSON representation
    of the record, excluding the 'signature' field itself.
    
    Args:
        record: Dictionary to sign (must be JSON-serializable)
        secret: Signing secret (bytes)
        
    Returns:
        Base64-encoded signature string
        
    Raises:
        TypeError: If record cannot be serialized
        ValueError: If secret is empty
        
    Example:
        >>> secret = b'my-secret-key'
        >>> record = {'email_id': '123', 'risk_score': 85}
        >>> sig = sign(record, secret)
        >>> record['signature'] = sig
    """
    if not secret:
        raise ValueError("Signing secret cannot be empty")
    
    # Convert string secret to bytes if needed
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    
    # Serialize record for signing
    try:
        message = _serialize_for_signing(record)
    except (TypeError, ValueError) as e:
        raise TypeError(f"Record cannot be serialized for signing: {e}")
    
    # Compute HMAC-SHA256
    signature_bytes = hmac.new(secret, message, hashlib.sha256).digest()
    
    # Encode to base64
    signature_b64 = base64.b64encode(signature_bytes).decode('ascii')
    
    return signature_b64


def verify(record: Dict[str, Any], signature: str, secret: bytes) -> bool:
    """
    Verify HMAC-SHA256 signature for a record.
    
    Args:
        record: Dictionary to verify (must contain 'signature' field or pass separately)
        signature: Base64-encoded signature to verify
        secret: Signing secret (bytes)
        
    Returns:
        True if signature is valid, False otherwise
        
    Example:
        >>> secret = b'my-secret-key'
        >>> record = {'email_id': '123', 'risk_score': 85, 'signature': 'abc...'}
        >>> is_valid = verify(record, record['signature'], secret)
    """
    if not secret:
        return False
    
    # Convert string secret to bytes if needed
    if isinstance(secret, str):
        secret = secret.encode('utf-8')
    
    try:
        # Compute expected signature
        expected_signature = sign(record, secret)
        
        # Use constant-time comparison to prevent timing attacks
        return hmac.compare_digest(signature, expected_signature)
        
    except Exception:
        # Any error during verification means invalid signature
        return False


def sign_analysis(analysis_json: Dict[str, Any], secret: bytes) -> Dict[str, Any]:
    """
    Sign an analysis JSON and return a copy with signature field.
    
    Args:
        analysis_json: Analysis record to sign
        secret: Signing secret (bytes)
        
    Returns:
        New dictionary with 'signature' field added
        
    Example:
        >>> secret = b'my-secret-key'
        >>> analysis = {'email_id': '123', 'risk_score': 85}
        >>> signed = sign_analysis(analysis, secret)
        >>> print(signed['signature'])
    """
    # Create a copy to avoid mutating original
    signed_record = analysis_json.copy()
    
    # Generate and add signature
    signature = sign(analysis_json, secret)
    signed_record['signature'] = signature
    
    return signed_record


def verify_analysis(signed_analysis: Dict[str, Any], secret: bytes) -> bool:
    """
    Verify a signed analysis record.
    
    Args:
        signed_analysis: Analysis record with 'signature' field
        secret: Signing secret (bytes)
        
    Returns:
        True if signature is valid, False otherwise
        
    Example:
        >>> secret = b'my-secret-key'
        >>> signed = {'email_id': '123', 'risk_score': 85, 'signature': 'abc...'}
        >>> is_valid = verify_analysis(signed, secret)
    """
    if 'signature' not in signed_analysis:
        return False
    
    signature = signed_analysis['signature']
    return verify(signed_analysis, signature, secret)


# Utility functions for working with hex-encoded secrets

def sign_with_hex_secret(record: Dict[str, Any], hex_secret: str) -> str:
    """
    Sign a record using a hex-encoded secret.
    
    Args:
        record: Dictionary to sign
        hex_secret: Hex-encoded secret string
        
    Returns:
        Base64-encoded signature
    """
    secret_bytes = bytes.fromhex(hex_secret)
    return sign(record, secret_bytes)


def verify_with_hex_secret(record: Dict[str, Any], signature: str, hex_secret: str) -> bool:
    """
    Verify a signature using a hex-encoded secret.
    
    Args:
        record: Dictionary to verify
        signature: Base64-encoded signature
        hex_secret: Hex-encoded secret string
        
    Returns:
        True if valid, False otherwise
    """
    secret_bytes = bytes.fromhex(hex_secret)
    return verify(record, signature, secret_bytes)


# Security notes:
# 1. Always use a cryptographically secure random secret (256+ bits)
# 2. Store signing secrets encrypted (e.g., in secrets.enc)
# 3. Use constant-time comparison (hmac.compare_digest) to prevent timing attacks
# 4. Signatures are deterministic - same input always produces same signature
# 5. HMAC-SHA256 provides both integrity and authenticity
