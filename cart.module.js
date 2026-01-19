export function initializeCartPage(app) {
    app.renderCartPage();
    // Use event delegation for cart actions
    const container = document.getElementById('cart-items-container');
    if (container) {
        container.addEventListener('click', (event) => {
            if (event.target.closest('.remove-item-btn')) app.handleRemoveFromCart(event);
            if (event.target.closest('.quantity-btn')) app.handleQuantityButtonClick(event);
        });
        container.addEventListener('change', (event) => {
            if (event.target.closest('.quantity-input')) app.handleUpdateQuantity(event);
        });
    }
}