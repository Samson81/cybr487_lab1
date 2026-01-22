import threading

# Based on the code from https://superfastpython.com/thread-return-values/
class CustomThread(threading.Thread):
    def __init__(self, target, **kwargs):
        super().__init__()
        if kwargs is None:
            kwargs = {}

        self._target = target
        self._kwargs = kwargs
        self.result = []

    def run(self):
        self.result = self._target(**self._kwargs)