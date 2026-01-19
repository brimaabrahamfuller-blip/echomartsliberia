export async function initializeHomePage(app) {
    app.loadHomepageCategories();
    await app.loadTrendingProducts();

    // Add event listeners for the newly created product cards
    const productGrid = document.getElementById('trending-products');
    if (productGrid) {
        productGrid.addEventListener('click', (event) => {
            const target = event.target;
            const productId = target.closest('[data-product-id]')?.dataset.productId;
            if (!productId) return; // productId is a string here

            if (target.closest('.add-to-cart-action')) app.addToCart(parseInt(productId, 10));
            if (target.closest('.favorite-action')) app.addToWishlist(parseInt(productId, 10));
            if (target.closest('.quick-view-action')) app.openQuickView(parseInt(productId, 10));
        });
    }
}