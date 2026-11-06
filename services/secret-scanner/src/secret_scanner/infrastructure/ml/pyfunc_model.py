from mlflow.models import set_model

from secret_scanner.infrastructure.ml.pyfunc import B0PythonModel

set_model(B0PythonModel())
