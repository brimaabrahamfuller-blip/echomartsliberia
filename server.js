// BrillixTechHub - Mìɔùn níìn Backend API
// Author: Gemini Code Assist

const bcrypt = require('bcryptjs'); // Ensure bcryptjs is imported
require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const cors = require('cors');
const { body, validationResult } = require('express-validator');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { Pool } = require('pg');
const rateLimit = require('express-rate-limit');
const { GoogleGenerativeAI } = require('@google/generative-ai');


const app = express();
const PORT = process.env.PORT || 3000;

// --- Middleware ---
// Enable Cross-Origin Resource Sharing so our frontend can talk to this backend
app.use(cors());

// Harden CORS for production. Replace 'https://your-frontend-domain.com' with your actual domain.
const corsOptions = {
  origin: process.env.NODE_ENV === 'production' 
    ? 'https://your-frontend-domain.com' 
    : '*', // Allow all for development
};
app.use(cors(corsOptions));


// Enable the express app to parse JSON formatted request bodies.
app.use(express.json());
// Enable the express app to parse cookies
app.use(cookieParser());
// Set various security HTTP headers
app.use(helmet());

// --- Database Connection ---
const pool = new Pool({
  user: process.env.DB_USER,
  host: process.env.DB_HOST,
  database: process.env.DB_DATABASE,
  password: process.env.DB_PASSWORD,
  port: process.env.DB_PORT,
});
console.log("Database connection pool created.");

// --- Security Middleware ---

// Rate Limiter: Protect against brute-force attacks
const apiLimiter = rateLimit({
	windowMs: 15 * 60 * 1000, // 15 minutes
	max: 100, // Limit each IP to 100 requests per window
	standardHeaders: true,
	legacyHeaders: false,
});
app.use('/api/', apiLimiter); // Apply to all API routes

/**
 * Authentication middleware to protect routes.
 * It verifies the JWT token from the Authorization header.
 */
const authMiddleware = (req, res, next) => {
  // Get token from header
  const token = req.cookies.token;

  // Check if not token
  if (!token) {
    return res.status(401).json({ message: 'No token, authorization denied' });
  }

  try {
    // Verify token
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Add seller from payload to request object
    req.user = decoded.user;
    next();
  } catch (err) {
    res.status(401).json({ message: 'Token is not valid' });
  }
};

/**
 * Authorization middleware to check user roles.
 * @param  {...string} roles - The roles allowed to access the route.
 */
const authorize = (...roles) => {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.type)) {
      return res.status(403).json({ message: 'Forbidden: You do not have permission to access this resource.' });
    }
    next();
  };
};

// --- API Routes ---

/**
 * @route   POST /api/sellers/register
 * @desc    Register a new seller
 * @access  Public
 */
app.post('/api/sellers/register', [
    // --- Input Validation ---
    body('email').isEmail().normalizeEmail().withMessage('Please enter a valid email address.'),
    body('password').isLength({ min: 8 }).withMessage('Password must be at least 8 characters long.'),
    body('businessName').not().isEmpty().trim().escape().withMessage('Business name is required.'),
    body('contactName').not().isEmpty().trim().escape().withMessage('Contact name is required.')
], async (req, res) => {
  const { businessName, contactName, email, password } = req.body;

  // Handle validation errors
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ message: errors.array()[0].msg });
  }

  const query = 'INSERT INTO sellers(id, business_name, contact_name, email, password) VALUES($1, $2, $3, $4, $5) RETURNING id';
  const sellerId = `seller-${Date.now()}`;

  try {
    // Check if email already exists
    const existingSeller = await pool.query('SELECT id FROM sellers WHERE email = $1', [email]);
    if (existingSeller.rows.length > 0) {
      return res.status(409).json({ message: 'Email already registered.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const values = [sellerId, businessName, contactName, email, hashedPassword];

    await pool.query(query, values);

    res.status(201).json({
      message: `Seller account for ${businessName} created successfully. Pending review.`,
      sellerId: sellerId
    });
  } catch (error) {
    console.error('Error during seller registration:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

/**
 * @route   POST /api/sellers/login
 * @desc    Authenticate a seller and return a token (mocked)
 * @access  Public
 */
app.post('/api/sellers/login', [
    body('email').isEmail().normalizeEmail(),
    body('password').not().isEmpty()
], async (req, res) => {
  const { email, password } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ message: 'Invalid input.' });

  try {
    const result = await pool.query('SELECT * FROM sellers WHERE email = $1', [email]);
    const seller = result.rows[0];

    if (!seller || !seller.password) {
      return res.status(404).json({ message: 'Invalid credentials. Seller not found.' });
    }

    const isMatch = await bcrypt.compare(password, seller.password);
    if (!isMatch) { 
      return res.status(400).json({ message: 'Invalid credentials. Password incorrect.' });
    }

    // Create JWT Payload
    const payload = {
      user: {
        id: seller.id,
        type: 'seller'
      },
    };

    // Sign and return the token
    jwt.sign(
      payload,
      process.env.JWT_SECRET,
      { expiresIn: '5h' }, // Token expires in 5 hours
      (err, token) => {
        if (err) throw err;
        res.cookie('token', token, {
          httpOnly: true, // The cookie is not accessible via JavaScript
          secure: process.env.NODE_ENV === 'production', // Only send over HTTPS in production
          sameSite: 'strict', // Mitigates CSRF attacks
          maxAge: 5 * 60 * 60 * 1000 // 5 hours
        }).json({ message: 'Login successful.' });
      }
    );
  } catch (error) {
    console.error('Error during seller login:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

/**
 * @route   GET /api/auth/me
 * @desc    Get current authenticated user
 * @access  Private
 */
app.get('/api/auth/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

/**
 * @route   POST /api/affiliates/register
 * @desc    Register a new affiliate
 * @access  Public
 */
app.post('/api/affiliates/register', [
    body('contactName').not().isEmpty().trim().escape(),
    body('email').isEmail().normalizeEmail(),
    body('password').isLength({ min: 8 }),
    body('socialMedia').optional().trim().escape(),
    body('paymentInfo').optional().trim().escape()
], async (req, res) => {
  const { contactName, email, password, socialMedia, paymentInfo } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ message: 'Invalid data provided.' });

  const query = 'INSERT INTO affiliates(id, contact_name, email, password, social_media, payment_info, referral_code) VALUES($1, $2, $3, $4, $5, $6, $7)';
  const affiliateId = `aff-${Date.now()}`;
  const referralCode = contactName.toLowerCase().replace(/\s+/g, '-') + '-' + Math.random().toString(36).slice(2, 6);

  try {
    const existingAffiliate = await pool.query('SELECT id FROM affiliates WHERE email = $1', [email]);
    if (existingAffiliate.rows.length > 0) {
      return res.status(409).json({ message: 'This email is already registered in our affiliate program.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const values = [affiliateId, contactName, email, hashedPassword, socialMedia, paymentInfo, referralCode];

    await pool.query(query, values);

    res.status(201).json({
      message: `Welcome to the program, ${contactName}! Your application is under review.`
    });
  } catch (error) {
    console.error('Error during affiliate registration:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

/**
 * @route   POST /api/affiliates/login
 * @desc    Authenticate an affiliate
 * @access  Public
 */
app.post('/api/affiliates/login', [
    body('email').isEmail().normalizeEmail(),
    body('password').not().isEmpty()
], async (req, res) => {
  const { email, password } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ message: 'Invalid input.' });

  try {
    const result = await pool.query('SELECT * FROM affiliates WHERE email = $1', [email]);
    const affiliate = result.rows[0];

    if (!affiliate || !affiliate.password) {
      return res.status(404).json({ message: 'Invalid credentials. Affiliate not found.' });
    }

    const isMatch = await bcrypt.compare(password, affiliate.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid credentials.' });
    }

    // Create JWT Payload
    const payload = {
      user: {
        id: affiliate.id,
        type: 'affiliate'
      }
    };

    // Sign and return the token
    jwt.sign(
      payload,
      process.env.JWT_SECRET,
      { expiresIn: '5h' },
      (err, token) => {
        if (err) throw err;
        res.cookie('token', token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          sameSite: 'strict',
          maxAge: 5 * 60 * 60 * 1000
        }).json({ message: 'Login successful.' });
      }
    );
  } catch (error) {
    console.error('Error during affiliate login:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

/**
 * @route   POST /api/drivers/register
 * @desc    Register a new driver
 * @access  Public
 */
app.post('/api/drivers/register', [
    body('contactName').not().isEmpty().trim().escape(),
    body('phone').isMobilePhone('any').withMessage('Please enter a valid phone number.'),
    body('password').isLength({ min: 8 }),
    body('vehicleType').optional().trim().escape(),
    body('licenseNumber').optional().trim().escape()
], async (req, res) => {
  const { contactName, phone, password, vehicleType, licenseNumber } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ message: errors.array()[0].msg });

  const query = 'INSERT INTO drivers(id, contact_name, phone, password, vehicle_type, license_number) VALUES($1, $2, $3, $4, $5, $6)';
  const driverId = `driver-${Date.now()}`;

  try {
    const existingDriver = await pool.query('SELECT id FROM drivers WHERE phone = $1', [phone]);
    if (existingDriver.rows.length > 0) {
      return res.status(409).json({ message: 'This phone number is already registered.' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const values = [driverId, contactName, phone, hashedPassword, vehicleType, licenseNumber];

    await pool.query(query, values);

    res.status(201).json({
      message: `Welcome, ${contactName}! Your application to become a driver is under review.`
    });
  } catch (error) {
    console.error('Error during driver registration:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

/**
 * @route   POST /api/drivers/login
 * @desc    Authenticate a driver and return a token
 * @access  Public
 */
app.post('/api/drivers/login', [
    body('phone').not().isEmpty(),
    body('password').not().isEmpty()
], async (req, res) => {
  const { phone, password } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ message: 'Invalid input.' });

  try {
    const result = await pool.query('SELECT * FROM drivers WHERE phone = $1', [phone]);
    const driver = result.rows[0];

    if (!driver || !driver.password) {
      return res.status(404).json({ message: 'Invalid credentials. Driver not found.' });
    }

    const isMatch = await bcrypt.compare(password, driver.password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid credentials. Password incorrect.' });
    }

    // Create JWT Payload
    const payload = {
      user: {
        id: driver.id,
        type: 'driver'
      }
    };

    // Sign and return the token
    jwt.sign(
      payload,
      process.env.JWT_SECRET,
      { expiresIn: '5h' },
      (err, token) => {
        if (err) throw err;
        res.cookie('token', token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === 'production',
          sameSite: 'strict',
          maxAge: 5 * 60 * 60 * 1000
        }).json({ message: 'Login successful.' });
      }
    );
  } catch (error) {
    console.error('Error during driver login:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

/**
 * @route   POST /api/orders
 * @desc    Create a new order
 * @access  Public
 */
app.post('/api/orders', [
    body('customer.fullname').not().isEmpty().trim().escape().withMessage('Name is required'),
    body('customer.email').isEmail().normalizeEmail().withMessage('Valid email required'),
    body('customer.phone').not().isEmpty().trim().escape().withMessage('Phone is required'),
    body('customer.address').not().isEmpty().trim().escape().withMessage('Address is required'),
    body('items').isArray({ min: 1 }).withMessage('Cart cannot be empty')
], async (req, res) => {
  const { customer, items, subtotal, shipping } = req.body;

  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ message: 'Invalid order data provided.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN'); // Start a transaction

    const orderId = `ORD-${Date.now()}`;
    let calculatedSubtotal = 0;
    const calculatedShipping = 500; // Fixed shipping for now, or fetch from DB logic

    // 1. Validate Items & Calculate Total (Server-Side Source of Truth)
    const validatedItems = [];
    
    for (const item of items) {
        // Fetch the REAL price and seller from the database
        const productRes = await client.query('SELECT id, price, seller_id, inventory, name FROM products WHERE id = $1', [item.id]);
        
        if (productRes.rows.length === 0) {
            throw new Error(`Product ${item.id} not found.`);
        }
        
        const product = productRes.rows[0];
        
        if (product.inventory < item.quantity) {
            throw new Error(`Insufficient stock for ${product.name}. Only ${product.inventory} left.`);
        }

        const itemTotal = parseFloat(product.price) * item.quantity;
        calculatedSubtotal += itemTotal;

        validatedItems.push({
            ...product,
            quantity: item.quantity,
            price: product.price // Use DB price, not client price
        });
    }

    const total = calculatedSubtotal + calculatedShipping;

    // Insert into orders table
    const orderQuery = `
      INSERT INTO orders(id, customer_name, customer_email, customer_phone, customer_address, subtotal, shipping, total)
      VALUES($1, $2, $3, $4, $5, $6, $7, $8)
      RETURNING *;
    `;
    const orderValues = [orderId, customer.fullname, customer.email, customer.phone, customer.address, calculatedSubtotal, calculatedShipping, total];
    const orderResult = await client.query(orderQuery, orderValues);
    const newOrder = orderResult.rows[0];

    // Insert into order_items table for each item
    for (const item of validatedItems) {
      const itemQuery = `
        INSERT INTO order_items(order_id, product_id, quantity, price, seller_id)
        VALUES($1, $2, $3, $4, $5);
      `;
      const itemValues = [orderId, item.id, item.quantity, item.price, item.seller_id];
      await client.query(itemQuery, itemValues);
      
      // Update Inventory
      await client.query('UPDATE products SET inventory = inventory - $1 WHERE id = $2', [item.quantity, item.id]);
    }

    await client.query('COMMIT'); // Commit the transaction

    console.log(`New order created in database: ${newOrder.id}`);
    res.status(201).json({ message: 'Order created successfully!', order: newOrder });
  } catch (error) {
    await client.query('ROLLBACK'); // Roll back the transaction on error
    console.error('Error creating order:', error);
    res.status(400).json({ message: error.message || 'Server error while creating order.' });
  } finally {
    client.release(); // Release the client back to the pool
  }
});
// --- Product & Category Management ---
app.get('/api/products', async (req, res) => {
    const query = `
        SELECT p.*, s.business_name as seller_name 
        FROM products p 
        LEFT JOIN sellers s ON p.seller_id = s.id
    `;
    try {
        const result = await pool.query(query);
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching products from database:', error);
        res.status(500).json({ message: 'Server error while fetching products.' });
    }
});

app.get('/api/products/:id', async (req, res) => {
    const query = `
        SELECT p.*, s.business_name as seller_name 
        FROM products p 
        LEFT JOIN sellers s ON p.seller_id = s.id 
        WHERE p.id = $1
    `;
    try {
        const result = await pool.query(query, [req.params.id]);
        if (result.rows.length > 0) {
            res.json(result.rows[0]);
        } else {
            res.status(404).json({ message: 'Product not found.' });
        }
    } catch (error) {
        console.error(`Error fetching product ${req.params.id}:`, error);
        res.status(500).json({ message: 'Server error while fetching product.' });
    }
});

app.get('/api/shops/:sellerId', async (req, res) => {
    const { sellerId } = req.params;
    try {
        const sellerResult = await pool.query('SELECT id, business_name FROM sellers WHERE id = $1', [sellerId]);
        if (sellerResult.rows.length === 0) return res.status(404).json({ message: 'Shop not found.' });

        const productsResult = await pool.query('SELECT * FROM products WHERE seller_id = $1 ORDER BY created_at DESC', [sellerId]);

        res.json({ seller: sellerResult.rows[0], products: productsResult.rows });
    } catch (error) {
        console.error(`Error fetching shop data for seller ${sellerId}:`, error);
        res.status(500).json({ message: 'Server error while fetching shop data.' });
    }
});

app.get('/api/categories', async (req, res) => {
    try {
        const result = await pool.query('SELECT DISTINCT category FROM products WHERE category IS NOT NULL');
        const categoryData = result.rows.map(row => ({
            name: row.category.charAt(0).toUpperCase() + row.category.slice(1),
            slug: row.category
        }));
        res.json(categoryData);
    } catch (error) {
        console.error('Error fetching categories:', error);
        res.status(500).json({ message: 'Server error while fetching categories.' });
    }
});
/**
 * @route   GET /api/sellers/:sellerId/analytics (Refined)
 * @desc    Get analytics data for a seller
 * @access  Private (for sellers)
 */
app.get('/api/sellers/:sellerId/analytics', authMiddleware, authorize('seller'), async (req, res) => {
  const { sellerId } = req.params;

  // Authorization check: Ensure the authenticated seller can only access their own analytics
  if (req.user.id !== sellerId) {
    return res.status(403).json({ message: 'Forbidden: You can only access your own analytics.' });
  }

  try {
    // Query to get all items sold by this seller
    const itemsQuery = 'SELECT * FROM order_items WHERE seller_id = $1';
    const itemsResult = await pool.query(itemsQuery, [sellerId]);
    const sellerItems = itemsResult.rows;

    // Get unique order IDs for this seller
    const orderIds = [...new Set(sellerItems.map(item => item.order_id))];

    // Query to get the details of those orders
    const ordersQuery = 'SELECT * FROM orders WHERE id = ANY($1::varchar[]) ORDER BY created_at DESC';
    const ordersResult = await pool.query(ordersQuery, [orderIds]);
    const sellerOrders = ordersResult.rows;

    // Calculate total revenue and units sold for this seller
    const totalRevenue = sellerItems.reduce((sum, item) => sum + (parseFloat(item.price) * item.quantity), 0);
    const totalUnitsSold = sellerItems.reduce((sum, item) => sum + item.quantity, 0);

    // Filter for recent orders (last 30 days) for display
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const recentSellerOrders = sellerOrders.filter(o => new Date(o.created_at) > thirtyDaysAgo);

    // 2. Calculate Top Performing Products
    const productPerformance = {};
    for (const item of sellerItems) {
      // We need to get the product name from the products table
      const productResult = await pool.query('SELECT name FROM products WHERE id = $1', [item.product_id]);
      const productName = productResult.rows.length > 0 ? productResult.rows[0].name : 'Unknown Product';

      if (!productPerformance[productName]) {
        productPerformance[productName] = { unitsSold: 0, revenue: 0 };
      }
      productPerformance[productName].unitsSold += item.quantity;
      productPerformance[productName].revenue += parseFloat(item.price) * item.quantity;
    }

    const topProducts = Object.entries(productPerformance)
      .map(([name, data]) => ({ name, ...data }))
      .sort((a, b) => b.revenue - a.revenue)
      .slice(0, 5);

    // 4. Find Low Stock Items (New!) - This would require an inventory column on the products table
    const lowStockProducts = []; // Placeholder for now
    const sellerProductsResult = await pool.query('SELECT id, name, inventory FROM products WHERE seller_id = $1 AND inventory < 10', [sellerId]);
    sellerProductsResult.rows.forEach(p => {
      lowStockProducts.push({ name: p.name, stock: p.inventory, id: p.id });
    });

    // Mock other data (these are not seller-specific in this mock, but would be in a real system)

    let proInsights = null;
    if (req.query.tier === 'pro') {
      proInsights = {
        demographics: {
          age: [
            { range: '18-24', percentage: 35 },
            { range: '25-34', percentage: 45 },
            { range: '35-44', percentage: 15 },
            { range: '45+', percentage: 5 },
          ],
          gender: [
            { type: 'Female', percentage: 65 },
            { type: 'Male', percentage: 35 },
          ]
        },
        regionalSales: [
          { region: 'Montserrado', sales: 80000 },
          { region: 'Nimba', sales: 25000 },
          { region: 'Bong', sales: 15000 },
        ],
        aiTrends: [
          { trend: 'Demand for "Lappa" print skirts is up 40% this month.', icon: 'fas fa-arrow-up', color: 'var(--success)' },
          { trend: 'Customers are searching for "Men\'s Formal Wear" more frequently on weekends.', icon: 'fas fa-search', color: 'var(--primary)' },
        ]
      };
    }

    const analyticsData = {
      kpis: {
        revenue: totalRevenue,
        orders: sellerOrders.length,
        unitsSold: totalUnitsSold,
      },
      recentOrders: recentSellerOrders.slice(0, 5).map(o => ({ id: o.id, customerName: o.customer_name, total: parseFloat(o.total), status: o.status, createdAt: o.created_at })),
      topProducts: topProducts,
      lowStockProducts: lowStockProducts,
      // Idea #25: AI Fraud Detection
      flaggedTransactions: [
        { orderId: 'ORD-X2V9', customer: 'New Customer', reason: 'Unusually large order value', amount: 95000 }
      ],
      // These would come from a real analytics service
      topTrafficSources: [
        { source: 'Instagram', visitors: 850, sales: 45000 },
        { source: 'Facebook', visitors: 620, sales: 32000 },
        { source: 'Direct', visitors: 410, sales: 28800 },
      ],
      proInsights: proInsights,
    };

    res.json(analyticsData);
  } catch (error) {
    console.error('Error fetching analytics:', error);
    res.status(500).json({ message: 'Server error fetching analytics.' });
  }
});

// --- Idea #16: AI Personal Stylist ---
app.post('/api/ai/stylist', async (req, res) => {
    const { query } = req.body;
    console.log(`AI Stylist query: "${query}"`);
    
    try {
        // DATABASE FIX: Query the real products table instead of a static JSON file
        // Simple random selection for demo purposes, but pulling from the REAL source of truth
        const result = await pool.query('SELECT * FROM products ORDER BY RANDOM() LIMIT 3');
        res.json(result.rows);
    } catch (error) {
        console.error('AI Stylist DB Error:', error);
        res.status(500).json({ message: 'Failed to fetch stylist recommendations.' });
    }
});

// --- Idea #17: "Shop the Look" Bundles ---
app.get('/api/looks/:lookId', async (req, res) => {
    const { lookId } = req.params;
    try {
        // Fetch the main look details
        const lookResult = await pool.query('SELECT * FROM looks WHERE id = $1', [lookId]);
        if (lookResult.rows.length === 0) {
            return res.status(404).json({ message: 'Look not found.' });
        }
        const look = lookResult.rows[0];

        // Fetch the associated products for the look
        const productsQuery = `
            SELECT p.* FROM products p
            JOIN look_products lp ON p.id = lp.product_id
            WHERE lp.look_id = $1;
        `;
        const productsResult = await pool.query(productsQuery, [lookId]);

        res.json({ ...look, products: productsResult.rows });
    } catch (error) {
        console.error(`Error fetching look ${lookId}:`, error);
        res.status(500).json({ message: 'Server error while fetching look.' });
    }
});

// --- Idea #18: Personalized Style Quiz ---
app.post('/api/users/style-preference', (req, res) => {
    const { userId, preferences } = req.body;
    console.log(`Style preferences for user ${userId}:`, preferences);
    // In a real app, save this to the user's profile in the database.
    res.json({ message: 'Preferences saved!' });
});

// --- Idea #19: Wishlist & Alerts ---
app.get('/api/wishlist', authMiddleware, async (req, res) => {
    const { id: userId } = req.user;
    try {
        const query = `
            SELECT p.* FROM products p
            JOIN wishlist_items w ON p.id = w.product_id
            WHERE w.user_id = $1
            ORDER BY w.created_at DESC;
        `;
        const result = await pool.query(query, [userId]);
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching wishlist:', error);
        res.status(500).json({ message: 'Server error while fetching wishlist.' });
    }
});

app.post('/api/wishlist', authMiddleware, [
    body('productId').isInt().withMessage('Product ID must be an integer.')
], async (req, res) => {
    const { id: userId } = req.user;
    const { productId } = req.body;
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ message: errors.array()[0].msg });
    try {
        const query = 'INSERT INTO wishlist_items (user_id, product_id) VALUES ($1, $2) ON CONFLICT (user_id, product_id) DO NOTHING';
        await pool.query(query, [userId, productId]);
        res.status(201).json({ message: 'Product added to wishlist.' });
    } catch (error) {
        console.error('Error adding to wishlist:', error);
        res.status(500).json({ message: 'Server error while adding to wishlist.' });
    }
});

app.delete('/api/wishlist/:productId', authMiddleware, async (req, res) => {
    const { id: userId } = req.user;
    const { productId } = req.params;
    try {
        const query = 'DELETE FROM wishlist_items WHERE user_id = $1 AND product_id = $2';
        await pool.query(query, [userId, productId]);
        res.status(200).json({ message: 'Product removed from wishlist.' });
    } catch (error) {
        console.error('Error removing from wishlist:', error);
        res.status(500).json({ message: 'Server error while removing from wishlist.' });
    }
});


// --- Idea #31: Style Board ---
app.get('/api/users/:userId/styleboard', async (req, res) => {
    const { userId } = req.params;
    try {
        const query = 'SELECT product_id FROM styleboard_items WHERE user_id = $1';
        const result = await pool.query(query, [userId]);
        res.json(result.rows.map(row => row.product_id));
    } catch (error) {
        console.error('Error fetching styleboard:', error);
        res.status(500).json({ message: 'Server error while fetching styleboard.' });
    }
});

app.post('/api/users/:userId/styleboard/add', [
    body('productId').isInt()
], async (req, res) => {
    const { userId } = req.params;
    const { productId } = req.body;
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ message: 'Invalid Product ID.' });
    try {
        const query = 'INSERT INTO styleboard_items (user_id, product_id) VALUES ($1, $2) ON CONFLICT (user_id, product_id) DO NOTHING';
        await pool.query(query, [userId, productId]);
        res.status(201).json({ message: 'Product added to styleboard.' });
    } catch (error) {
        console.error('Error adding to styleboard:', error);
        res.status(500).json({ message: 'Server error while adding to styleboard.' });
    }
});

// --- Idea #20: Seller Collaboration Hub ---
app.get('/api/collaborations', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM collaborations ORDER BY created_at DESC');
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching collaborations:', error);
        res.status(500).json({ message: 'Server error while fetching collaborations.' });
    }
});
app.post('/api/collaborations', [
    body('sellerId').not().isEmpty().trim().escape(),
    body('sellerName').not().isEmpty().trim().escape(),
    body('title').not().isEmpty().trim().escape(),
    body('body').not().isEmpty().trim().escape()
], async (req, res) => {
    const { sellerId, sellerName, title, body } = req.body;
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ message: 'All fields are required.' });
    const postId = `collab-${Date.now()}`;
    const query = 'INSERT INTO collaborations(id, seller_id, seller_name, title, body) VALUES($1, $2, $3, $4, $5) RETURNING *';
    const values = [postId, sellerId, sellerName, title, body];
    try {
        const result = await pool.query(query, values);
        res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error('Error creating collaboration post:', error);
        res.status(500).json({ message: 'Server error while creating collaboration post.' });
    }
});

// --- Idea #21: Raw Material Sourcing Marketplace ---
app.get('/api/materials', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM materials');
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching materials:', error);
        res.status(500).json({ message: 'Server error while fetching materials.' });
    }
});

// --- Idea #22: AI-Powered Pricing Assistant ---
app.post('/api/ai/suggest-price', (req, res) => {
    const { title } = req.body;
    console.log(`AI Pricing for: "${title}"`);
    // Simple mock logic
    const basePrice = 3000;
    const variation = Math.floor(Math.random() * 2000) - 1000;
    const suggested = basePrice + variation;
    res.json({ low: suggested - 500, high: suggested + 500 });
});

// --- Idea #23: "Request Custom Order" ---
app.post('/api/orders/custom', (req, res) => {
    const { customerId, sellerId, request } = req.body;
    console.log(`Custom order request from ${customerId} to ${sellerId}: "${request}"`);
    // In a real app, this would create a message thread or a draft order.
    res.json({ message: 'Your request has been sent to the seller.' });
});

// --- Idea #24: Automated Returns Portal ---
app.post('/api/returns', (req, res) => {
    const { orderId, reason } = req.body;
    console.log(`Return initiated for order ${orderId}. Reason: ${reason}`);
    // In a real app, this would update the order status and notify the seller.
    res.json({ message: 'Return request submitted. You will receive instructions via email.' });
});


app.get('/api/drivers/earnings', async (req, res) => {
    // TODO: Implement DB table for driver earnings
    res.json({ today: 0, thisWeek: 0, thisMonth: 0, allTime: 0, payouts: [] });
});

app.get('/api/drivers/performance', async (req, res) => {
    // TODO: Implement DB table for driver performance
    res.json({ rating: '5.0', onTimeRate: '100%', acceptanceRate: '100%', achievements: [], todayEarnings: 0 });
});

app.post('/api/drivers/jobs/:jobId/accept', async (req, res) => {
    const { driverId } = req.body;
    console.log(`Driver ${driverId} accepted job ${req.params.jobId}`);
    // In a real app, update order status and assign to driver
    res.status(200).json({ message: 'Job accepted.' });
});

app.post('/api/drivers/jobs/:jobId/pickup', (req, res) => {
    console.log(`Job ${req.params.jobId} marked as picked up.`);
    res.status(200).json({ message: 'Status updated.' });
});

app.post('/api/drivers/jobs/:jobId/deliver', (req, res) => {
    console.log(`Job ${req.params.jobId} marked as delivered.`);
    res.status(200).json({ message: 'Job completed.' });
});

// --- Idea #27: "Follow Seller" Feature ---
app.post('/api/sellers/:sellerId/follow', (req, res) => {
    const { userId } = req.body;
    console.log(`User ${userId} is now following seller ${req.params.sellerId}`);
    res.json({ message: 'You are now following this seller!' });
});

// --- Idea #28: Customer Photo Galleries ---
app.post('/api/products/:productId/customer-photos', (req, res) => {
    // This would handle a file upload (e.g., using multer)
    console.log(`Received customer photo for product ${req.params.productId}`);
    res.json({ message: 'Thank you for sharing your style!' });
});

// --- Idea #29: Local Pickup Points ---
app.get('/api/pickup-points', (req, res) => {
    res.json([
        { id: 'pickup-1', name: 'iCampus, Carey Street', price: 0 },
        { id: 'pickup-2', name: 'Royal Hotel, Sinkor', price: 0 }
    ]);
});

// --- Idea #30: "Mìɔùn níìn Stories" ---
app.get('/api/stories', async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM stories');
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching stories:', error);
        res.status(500).json({ message: 'Server error while fetching stories.' });
    }
});

// --- Idea #41: Seller Micro-Financing ---
app.get('/api/sellers/:sellerId/financing/eligibility', async (req, res) => {
    // Mock logic: All sellers are eligible for now
    res.json({ eligible: true, maxAmount: 100000 });
});
app.post('/api/sellers/:sellerId/financing/apply', [
    body('amount').isNumeric().withMessage('Loan amount must be a number.'),
    body('purpose').not().isEmpty().trim().escape().withMessage('Purpose of loan is required.')
], async (req, res) => {
    const { amount, purpose } = req.body;
    const { sellerId } = req.params;
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ message: errors.array()[0].msg });
    const loanId = `loan-${Date.now()}`;
    const query = 'INSERT INTO financing_applications(id, seller_id, amount, purpose) VALUES($1, $2, $3, $4)';
    const values = [loanId, sellerId, amount, purpose];
    try {
        await pool.query(query, values);
        console.log(`New loan application from ${sellerId} for LRD ${amount}`);
        res.status(201).json({ message: 'Loan application submitted successfully.' });
    } catch (error) {
        console.error('Error submitting financing application:', error);
        res.status(500).json({ message: 'Server error while submitting application.' });
    }
});

// --- Idea #42: In-Platform Ad Network ---
app.get('/api/sellers/:sellerId/campaigns', async (req, res) => {
    // TODO: Implement DB table for campaigns. Returning empty for now.
    res.json([]);
});
app.post('/api/sellers/:sellerId/campaigns', async (req, res) => {
    // TODO: Implement DB insert
    res.status(501).json({ message: 'Campaign creation not yet implemented.' });
});

// --- Idea #36: Mìɔùn níìn Fulfillment ---
app.get('/api/sellers/:sellerId/fulfillment/inventory', (req, res) => {
    // Mock data for inventory stored at our hub
    res.json([
        { sku: 'MFH-AMD-01', productName: 'Ankara Maxi Dress', available: 12, status: 'In Stock' },
        { sku: 'MFH-CB-03', productName: 'Corporate Blazer', available: 3, status: 'Low Stock' }
    ]);
});

// --- Idea #38: Automated Returns ---
app.post('/api/returns/initiate', (req, res) => {
    const { orderId, email } = req.body;
    console.log(`Return lookup for Order ${orderId} with email ${email}`);
    // In a real app, you'd find the order and send a return link.
    // For now, we just confirm we got the request.
    res.json({ message: `If an order is found for ${orderId}, return instructions will be sent to ${email}.` });
});

// --- Idea #44: Wholesale & Bulk Order Portal ---
app.get('/api/sellers/:sellerId/wholesale/inquiries', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

app.post('/api/sellers/:sellerId/wholesale/settings', (req, res) => {
    const { sellerId } = req.params;
    const { isEnabled, moq } = req.body;
    console.log(`Wholesale settings for seller ${sellerId} updated:`);
    // In a real app, save this to the seller's profile in the database.
    console.log(`- Enabled: ${isEnabled}`);
    console.log(`- MOQ: ${moq}`);
    // In a real app, save this to the seller's profile in the database.
    res.json({ message: 'Settings saved successfully.' });
});

// --- Idea #45: Seller Services Marketplace ---
app.get('/api/services', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

// --- Idea #49: "Drop" Culture & Hype-Cycle Notifications ---
app.get('/api/sellers/:sellerId/drops', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

app.get('/api/drops/product/:productId', async (req, res) => {
    res.status(404).json({ message: 'No active drop scheduled.' });
});

app.post('/api/drops/:dropId/subscribe', (req, res) => {
    const { email } = req.body;
    console.log(`Email ${email} subscribed to drop ${req.params.dropId}`);
    res.json({ message: "You're on the list! We'll notify you when this item drops." });
});

// --- Idea #50: Brand Ambassador Portal ---
app.get('/api/ambassadors/:ambassadorId', (req, res) => {
  // Mock data for a brand ambassador. In a real app, retrieve from a database.
  const ambassador = { id: req.params.ambassadorId, name: 'Fatu Jalloh', referralCode: 'FATU-2024', clicks: 150, sales: 25, earnings: 125000 };
  console.log(`Returning ambassador data for ${req.params.ambassadorId}`);
  res.json(ambassador);
});


app.get('/api/culture-trails', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

app.get('/api/users/:userId/badges', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

app.get('/api/leaderboard', async (req, res) => {
    // TODO: Implement DB table. Returning empty for now.
    res.json([]);
});

// --- Idea #33: Co-Shopping ---
app.post('/api/co-shopping/create-session', (req, res) => {
    const sessionId = `session-${Date.now()}`;
    const shareableLink = `http://localhost:3000/index.html?session=${sessionId}`;
    console.log(`Co-shopping session created: ${sessionId}`);
    res.json({ shareableLink });
});

// --- Idea #3: Community Hub ---
app.get('/api/community/posts', async (req, res) => {
    const query = `
        SELECT 
            cp.*,
            COALESCE(
                (SELECT json_agg(json_build_object('user', pc.user_name, 'text', pc.comment_text))
                 FROM post_comments pc 
                 WHERE pc.post_id = cp.id), 
                '[]'::json
            ) as comments
        FROM community_posts cp
        ORDER BY cp.created_at DESC;
    `;
    try {
        const result = await pool.query(query);
        // The JSON file used 'postId', but the table uses 'id'. Let's map it for frontend consistency.
        const posts = result.rows.map(p => ({ ...p, postId: p.id }));
        res.json(posts);
    } catch (error) {
        console.error('Error fetching community posts:', error);
        res.status(500).json({ message: 'Server error while fetching community posts.' });
    }
});

app.post('/api/community/posts', authMiddleware, [
    body('caption').not().isEmpty().trim().escape().withMessage('Caption is required.'),
    body('taggedProductId').optional({ checkFalsy: true }).isInt().withMessage('Invalid Product ID.')
], async (req, res) => {
    const { caption, taggedProductId } = req.body;
    const errors = validationResult(req);
    if (!errors.isEmpty()) return res.status(400).json({ message: errors.array()[0].msg });
    const { id: userId, type: userType } = req.user; // Get user info from the verified token

    const postId = `post-${Date.now()}`;
    // In a real app, you would handle file uploads properly. For this demo, we use a placeholder.
    const placeholderMediaUrl = 'https://images.unsplash.com/photo-1551028719-00167b16eac5?w=500';

    try {
        // Determine which table to query for user info based on role
        let userQuery;
        if (userType === 'seller') userQuery = 'SELECT contact_name as name FROM sellers WHERE id = $1';
        else if (userType === 'affiliate') userQuery = 'SELECT contact_name as name FROM affiliates WHERE id = $1';
        else if (userType === 'driver') userQuery = 'SELECT contact_name as name FROM drivers WHERE id = $1';

        let userName = 'Echomart User';
        if (userQuery) {
            const userResult = await pool.query(userQuery, [userId]);
            if (userResult.rows.length > 0) userName = userResult.rows[0].name;
        }

        const insertQuery = `
            INSERT INTO community_posts(id, user_id, user_type, user_name, caption, tagged_product_id, media_url, media_type)
            VALUES($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING *;
        `;
        // Use null for taggedProductId if it's an empty string
        const productIdOrNull = taggedProductId ? parseInt(taggedProductId, 10) : null;
        const values = [postId, userId, userType, userName, caption, productIdOrNull, placeholderMediaUrl, 'image'];

        const result = await pool.query(insertQuery, values);
        const newPost = { ...result.rows[0], postId: result.rows[0].id };

        console.log('New community post created in database by authenticated user:', newPost);
        res.status(201).json(newPost);
    } catch (error) {
        console.error('Error creating community post:', error);
        res.status(500).json({ message: 'Server error while creating post.' });
    }
});

// --- Help Center & Support ---
app.post('/api/support/voice-call', (req, res) => {
    // In a real app, this would connect to a Twilio/VoIP service.
    console.log('Voice call initiated with AI agent.');
    res.status(200).json({ message: 'Voice call connected.' });
});

app.post('/api/support/request-human', (req, res) => {
    console.log('Request for human agent received. Adding to queue.');
    res.status(200).json({ message: 'Request queued.' });
});

/**
 * @route   POST /api/logout
 * @desc    Logs the user out by clearing the cookie
 * @access  Public
 */
app.post('/api/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ message: 'Logout successful.' });
});

// --- AI Chat Endpoint ---

/**
 * @route   POST /api/ai/chat
 * @desc    Handles conversational AI requests, searches for products, and returns a response.
 * @access  Public
 */
app.post('/api/ai/chat', async (req, res) => {
  const { query, systemPrompt } = req.body;
  if (!query) {
    return res.status(400).json({ message: 'Query is required.' });
  }

  try {
    // Step 1: Use the AI to interpret the user's query and extract a search term.
    const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
    const model = genAI.getGenerativeModel({ model: 'gemini-pro' });

    const interpretationPrompt = `
      Based on the user query below, extract a concise search term for a product database and generate a brief, friendly conversational response.
      Return ONLY a JSON object with two keys: "searchTerm" and "responseText".
      Example: If the user says "I need a nice dress for a wedding", you might return:
      { "searchTerm": "wedding dress", "responseText": "Of course! Here are some beautiful dresses perfect for a wedding." }

      User Query: "${query}"
    `;

    const interpretationResult = await model.generateContent(interpretationPrompt);
    const interpretationText = interpretationResult.response.text();
    
    // Clean and parse the AI's JSON response
    const jsonString = interpretationText.replace(/```json|```/g, '').trim();
    const { searchTerm, responseText } = JSON.parse(jsonString);

    let products = [];
    // Step 2: If the AI provided a search term, query the database.
    if (searchTerm) {
      // Use full-text search for better matching on name and description.
      // NOTE: You may need to create a full-text index on your products table for performance:
      // CREATE INDEX products_search_idx ON products USING GIN (to_tsvector('english', name || ' ' || description));
      const dbQuery = `
        SELECT * FROM products 
        WHERE to_tsvector('english', name || ' ' || description) @@ to_tsquery('english', $1)
        LIMIT 5;
      `;
      // Format the search term for to_tsquery (e.g., 'wedding dress' -> 'wedding & dress')
      const formattedSearchTerm = searchTerm.split(' ').join(' & ');
      const productResult = await pool.query(dbQuery, [formattedSearchTerm]);
      products = productResult.rows;
    }

    // Step 3: Return the conversational text and the found products.
    res.json({
      text: responseText || "Here's what I found for you.",
      products: products
    });

  } catch (error) {
    console.error('AI Chat Error:', error);
    // Provide a safe fallback response
    res.status(500).json({ 
      text: 'I had a little trouble searching for that. Could you try rephrasing your request?',
      products: [] 
    });
  }
});

// --- ADMIN DASHBOARD ENDPOINTS ---

/**
 * @route   POST /api/admin/login
 * @desc    Authenticate an admin and return a token
 * @access  Public
 */
app.post('/api/admin/login', async (req, res) => {
    const { email, password } = req.body;

    try {
        const result = await pool.query('SELECT * FROM admins WHERE email = $1', [email]);
        const admin = result.rows[0];

        if (!admin) return res.status(401).json({ message: 'Invalid credentials.' });

        const isMatch = await bcrypt.compare(password, admin.password);
        if (!isMatch) return res.status(401).json({ message: 'Invalid credentials.' });

        const payload = { user: { id: admin.id, type: 'admin' } };

        jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: '1h' }, (err, token) => {
            if (err) throw err;
            res.cookie('token', token, {
                httpOnly: true,
                secure: process.env.NODE_ENV === 'production',
                sameSite: 'strict',
                maxAge: 3600000
            }).json({ message: 'Login successful.' });
        });
    } catch (error) {
        console.error('Admin login error:', error);
        res.status(500).json({ message: 'Server error.' });
    }
});

/**
 * @route   GET /api/admin/stats
 * @desc    Get high-level stats for the admin dashboard
 * @access  Private (Admin only)
 */
app.get('/api/admin/stats', authMiddleware, authorize('admin'), async (req, res) => {
    try {
        const totalUsers = (await pool.query('SELECT COUNT(*) FROM sellers')).rows[0].count;
        const totalOrders = (await pool.query('SELECT COUNT(*) FROM orders')).rows[0].count;
        const totalRevenue = (await pool.query('SELECT SUM(total) FROM orders')).rows[0].sum;

        res.json({
            totalUsers: parseInt(totalUsers, 10),
            totalOrders: parseInt(totalOrders, 10),
            totalRevenue: parseFloat(totalRevenue)
        });
    } catch (error) {
        console.error('Error fetching admin stats:', error);
        res.status(500).json({ message: 'Server error fetching stats.' });
    }
});

/**
 * @route   GET /api/admin/users
 * @desc    Get a list of recent users
 * @access  Private (Admin only)
 */
app.get('/api/admin/users', authMiddleware, authorize('admin'), async (req, res) => {
    try {
        const query = `
            (SELECT id, contact_name, email, 'Seller' as type, created_at FROM sellers ORDER BY created_at DESC LIMIT 10)
            UNION ALL
            (SELECT id, contact_name, email, 'Affiliate' as type, created_at FROM affiliates ORDER BY created_at DESC LIMIT 10)
            ORDER BY created_at DESC LIMIT 10;
        `;
        const result = await pool.query(query);
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching admin users:', error);
        res.status(500).json({ message: 'Server error fetching users.' });
    }
});

app.get('/api/admin/orders', authMiddleware, authorize('admin'), async (req, res) => {
    try {
        const result = await pool.query('SELECT id, customer_name, total, status, created_at FROM orders ORDER BY created_at DESC LIMIT 10');
        res.json(result.rows);
    } catch (error) {
        console.error('Error fetching admin orders:', error);
        res.status(500).json({ message: 'Server error fetching orders.' });
    }
});

// --- Final Error Handling Middleware ---
app.use((err, req, res, next) => {
  console.error(err.stack); // Log the full error for developers

  // Don't leak stack trace to client in production
  if (process.env.NODE_ENV === 'production') {
    res.status(500).json({ message: 'An unexpected server error occurred.' });
  } else {
    res.status(500).send(err.stack);
  }
});

// --- Server Activation ---
app.listen(PORT, () => {
  console.log(`Mìɔùn níìn API server running on http://localhost:${PORT}`);
});