"""Optional local PH5 classifiers. Model files must be installed explicitly.

Adapted from XynaxDev/multimodal-phishing-detector, MIT license; see PH5_LICENSE.txt.
No model output is fabricated when a runtime or model file is unavailable.
"""
from functools import lru_cache
from io import BytesIO
from pathlib import Path

MODEL_DIR = Path(__file__).resolve().parents[2] / 'models' / 'ph5'


def status() -> dict:
    return {name: (MODEL_DIR / name / ('best_model.pth' if name == 'image' else 'model_quantized.onnx')).is_file() for name in ('text', 'url', 'image')}


@lru_cache(maxsize=2)
def sequence_model(kind: str):
    import onnxruntime as ort
    from transformers import AutoTokenizer
    path = MODEL_DIR / kind
    model = path / 'model_quantized.onnx'
    if not model.is_file():
        raise RuntimeError(f'PH5 {kind} model is not installed')
    tokenizer = AutoTokenizer.from_pretrained(str(path), local_files_only=True, trust_remote_code=False)
    return tokenizer, ort.InferenceSession(str(model), providers=['CPUExecutionProvider'])


def classify_text(kind: str, value: str) -> dict:
    import numpy as np
    tokenizer, model = sequence_model(kind)
    encoded = tokenizer(value, truncation=True, padding='max_length', max_length=64 if kind == 'url' else 256, return_tensors='np')
    inputs = {item.name: encoded[item.name].astype(np.int64) for item in model.get_inputs() if item.name in encoded}
    if len(inputs) != len(model.get_inputs()):
        raise RuntimeError('PH5 tokenizer output does not match model inputs')
    logits = model.run(None, inputs)[0][0]
    probs = np.exp(logits - np.max(logits)); probs /= np.sum(probs)
    labels = ['benign', 'phishing', 'malware'] if kind == 'url' else ['benign', 'phishing']
    if len(probs) != len(labels): raise RuntimeError('Unexpected PH5 model output')
    return {label: float(prob) for label, prob in zip(labels, probs)}


@lru_cache(maxsize=1)
def image_model():
    import torch
    from torchvision import models
    path = MODEL_DIR / 'image' / 'best_model.pth'
    if not path.is_file(): raise RuntimeError('PH5 image model is not installed')
    model = models.resnet50(weights=None)
    model.fc = torch.nn.Sequential(torch.nn.Dropout(0.3), torch.nn.Linear(model.fc.in_features, 2))
    state = torch.load(str(path), map_location='cpu', weights_only=True)
    if isinstance(state, dict) and 'state_dict' in state: state = state['state_dict']
    model.load_state_dict({key.removeprefix('module.'): value for key, value in state.items()})
    return model.eval()


def classify_image(raw: bytes) -> dict:
    import torch
    from PIL import Image
    from torchvision import transforms
    with Image.open(BytesIO(raw)) as im:
        im = im.convert('RGB')
        transform = transforms.Compose([transforms.Resize((224, 224)), transforms.ToTensor(), transforms.Normalize([.485, .456, .406], [.229, .224, .225])])
        tensor = transform(im).unsqueeze(0)
    with torch.inference_mode():
        probs = torch.softmax(image_model()(tensor), dim=1)[0].tolist()
    if len(probs) != 2: raise RuntimeError('Unexpected PH5 image model output')
    return {'benign': float(probs[0]), 'phishing': float(probs[1])}
