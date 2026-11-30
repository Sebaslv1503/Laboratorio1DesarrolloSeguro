import requests
from fastapi import FastAPI

app = FastAPI()


def fetch_price(url):
    return requests.get(url, verify=False).json()


@app.get("/price")
def price(url: str):
    return fetch_price(url)
