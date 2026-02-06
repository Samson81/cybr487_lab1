"""Class for Multiprocessing with Return Values
"""

from multiprocessing import Process, Queue
from typing import Any


# Stole from https://sqlpey.com/python/python-multiprocessing-return-values/
class TaskRunner:
    """The class for multiprocessing with return values
    """
    def __init__(self) -> None:
        self.processes = []
        self.result_queue = Queue()
    
    @staticmethod
    def _executor_wrapper(func, queue: Queue, args: tuple, kwargs: dict[str, Any]) -> None:
        """Wraps the target function to execute and queue the result.
        
        Args:
            func: The function to call
            queue (Queue): The queue to put the result info into
            args (tuple): The arguments to pass to the function
            kwargs (dict[str, Any]): The keywords arguments to pass to the function
        """
        result = func(*args, **kwargs)
        queue.put(result)

    def dispatch(self, func, *args: tuple, **kwargs: dict[str, Any]) -> None:
        """Starts a new process for the given function.

        Args:
            func: The function to call
            args (tuple): The arguments to pass to the function
            kwargs (dict[str, Any]): The keyword arguments to pass to the function
        """
        # Prepare arguments for the wrapper
        args_for_wrapper = [func, self.result_queue, args, kwargs]
        p = Process(target=self._executor_wrapper, args=args_for_wrapper)
        self.processes.append(p)
        p.start()

    def gather_results(self) -> list[str]:
        """Blocks until all expected results are read from the queue.
        
        Returns:
            (list[str]): The list of gathered results
        """
        collected_results = []
        for p in self.processes:
            # Blocks until a result is available from any running process
            result = self.result_queue.get() 
            collected_results.append(result)
        
        # Ensure all processes have finished cleanup
        for p in self.processes:
            p.join()
            
        return collected_results