# Offline walkthrough · Compare two payment attempts

The first payment for order `1042` failed. The retry succeeded. Find what changed using fictional traffic, with no system proxy or certificate setup required.

1. Open [checkout.har](checkout.har), click **Download raw file** on GitHub and drag the file into Mitmora. An empty session now shows 18 flows.
2. Enter `~m POST` in the search box to narrow the list to six requests. Select the **402** row for `pay.example.com/v1/payments`. Find `method` under **Request → Body**.
3. Switch to **Response → Body** to see `payment_declined`. Select the **200** row for the same path and compare both bodies.

![Light mode showing six POST requests and the card payment request body](images/filter-en.png)

The order ID and amount stayed the same. The payment method changed from `card` to `wallet`, and the second response reports `paid`. Ctrl-click to select both rows and right-click to export just those flows as HAR.
