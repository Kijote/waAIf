import unittest
from stream_corpus import inspect, stream_hf, stream_parquet

class StreamTests(unittest.TestCase):
    def test_limit(self):
        def rows():
            yield {"secret":"private fixture"}
            yield {"number":1}
            raise AssertionError("read beyond limit")
        self.assertEqual(inspect(rows(),2),{"records":2,"counts":{"mapping":2,"value_type:str":1,"value_type:int":1}})
    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            inspect([],0)
    def test_unpinned(self):
        with self.assertRaises(ValueError):
            stream_hf("example/example","main","train")
        with self.assertRaises(ValueError):
            next(stream_parquet("https://huggingface.co/datasets/example/example/resolve/main/data.parquet"))
