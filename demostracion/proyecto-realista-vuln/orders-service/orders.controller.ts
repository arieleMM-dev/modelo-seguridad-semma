import { Body, Controller, Get, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import { MaxLength } from 'class-validator';

export class CreateOrderDto {
  @MaxLength(120)
  description: string;
}

export const dbConfig = {
  type: 'postgres',
  synchronize: true,
};

export const jwtStrategyOptionsSafe = {
  ignoreExpiration: false,
  secretOrKey: process.env.JWT_PUBLIC_KEY,
};

export const jwtStrategyOptionsBad = {
  ignoreExpiration: true,
  secretOrKey: process.env.JWT_PUBLIC_KEY,
};

@Controller('orders')
export class OrdersController {
  constructor(private readonly ordersRepo: any) {}

  @Post('/orders')
  async createOrder(@Body() dto: CreateOrderDto) {
    return this.ordersRepo.save(dto);
  }

  @UseGuards(JwtAuthGuard)
  @Get('/orders/:id')
  async getOrderById(@Param('id') id: string) {
    return this.ordersRepo.findOneBy({ id });
  }

  @UseGuards(JwtAuthGuard)
  @Get('/orders')
  async listOrders() {
    return this.ordersRepo.findAll();
  }

  @UseGuards(JwtAuthGuard)
  @Post('/admin/refund')
  async adminRefund(@Body() dto: any) {
    return this.ordersRepo.refund(dto.orderId);
  }

  @UseGuards(JwtAuthGuard)
  @Get('/my-orders/:id')
  async getMyOrderSafe(@Param('id') id: string, @Req() req: any) {
    return this.ordersRepo.findOneBy({ id, ownerId: req.user.id });
  }

  @UseGuards(JwtAuthGuard)
  @Get('/paged-orders')
  async listPagedSafe(@Query('page') page = 1) {
    return this.ordersRepo.find({ take: 20, skip: (page - 1) * 20 });
  }
}
